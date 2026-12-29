// SPDX-License-Identifier: Apache-2.0

//! `atomos doc show` from the outside (decision 0314, roadmap M14.1): the
//! release document's model of a project, collected from its sources.
//!
//! Each test names its technique and its oracle. The model's form is held
//! to the schema generated from its types by atomos's JSON Schema checker
//! (`atomos-cyclonedx`, which shares no code with the model above the JSON
//! both read through, `atomos-json`, itself held to the unchanged
//! `serde_json` 1.0.157, `JSONTestSuite` and RFC 8785's outputs as its oracle),
//! and to the model's own reader; what a part holds, to the files it was
//! collected from, read here as a JSON value, not by the model's types;
//! and the absence of a person's
//! name (Q-489), to canaries put into every place a configuration names
//! one.

#[expect(
    dead_code,
    reason = "the program's runner, the copier and the golden copies alone: this target reads \
              projects and writes nothing"
)]
mod common;

use std::path::Path;

use atomos_testkit::timeout::Timeout;
use proptest::prelude::proptest;

use common::{Workspace, copied};

/// `atomos doc show -p <project>` with `arguments`: whether it succeeded,
/// what it answered and what it said.
fn shown(project: &Path, arguments: &[&str]) -> (bool, Vec<u8>, String) {
    let out = common::atomos()
        .timeout(Timeout::Start)
        .args([
            "doc".as_ref(),
            "show".as_ref(),
            "-p".as_ref(),
            project.as_os_str(),
        ])
        .args(arguments)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (
        out.status.success(),
        out.stdout,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// The model `atomos doc show` answers for `project`, which must succeed.
fn model(project: &Path, arguments: &[&str]) -> Vec<u8> {
    let (succeeded, answered, said) = shown(project, arguments);
    assert!(succeeded, "atomos doc show {}: {said}", project.display());
    answered
}

/// Every example project's directory, by its name.
fn example_projects() -> Vec<(String, std::path::PathBuf)> {
    let mut found: Vec<(String, std::path::PathBuf)> = std::fs::read_dir("../../examples")
        .expect("the examples")
        .map(|entry| entry.expect("an entry").path())
        .filter(|path| path.join(atomos_config::project::FILE).is_file())
        .map(|path| {
            let name = path
                .file_name()
                .expect("a name")
                .to_string_lossy()
                .into_owned();
            (name, path)
        })
        .collect();
    found.sort();
    assert!(found.len() >= 5, "the examples are there: {found:?}");
    found
}

/// The violations of `model` against the schema generated from the
/// model's types.
fn violations(model: &[u8]) -> Vec<String> {
    let schema = atomos_cyclonedx::read(&atomos_doc_model::schema().expect("the schema"), &[])
        .unwrap_or_else(|refused| panic!("the schema is read: {}", atomos_error::said(&refused)));
    let value: atomos_json::Value = atomos_json::from_slice(model).expect("the model is JSON");
    schema
        .violations(&value)
        .expect("within the budget")
        .iter()
        .map(ToString::to_string)
        .collect()
}

/// The parts of `model`, by the word each is named with.
fn parts(model: &[u8]) -> Vec<String> {
    let value: atomos_json::Value = atomos_json::from_slice(model).expect("the model is JSON");
    value["design"]["parts"]
        .as_array()
        .expect("the parts")
        .iter()
        .map(|part| {
            part.as_object()
                .and_then(|members| members.keys().next().cloned())
                .expect("a part of one member")
        })
        .collect()
}

/// Verifies: REQ-DOCUMENT-9, REQ-DOCUMENT-3. Technique: partition. Oracle: approved, reference.
/// Each example project's model: the copy approved, an instance of the
/// schema generated from the types, and read back by the model's reader.
#[test]
fn the_model_of_each_example_project_is_its_golden_and_an_instance_of_its_schema() {
    for (name, path) in example_projects() {
        let model = model(&path, &[]);
        assert_eq!(violations(&model), Vec::<String>::new(), "{name}");
        let read = atomos_doc_model::read(&model)
            .unwrap_or_else(|refused| panic!("{name}: {}", atomos_error::said(&refused)));
        assert_eq!(
            read.canonical().expect("canonical").as_bytes(),
            model.as_slice(),
            "{name}"
        );
        atomos_testkit::golden::held(
            Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/golden/doc/{name}.json")),
            model,
        );
    }
}

/// Verifies: REQ-DOCUMENT-9. Technique: partition. Oracle: approved.
/// The fuzz target `read_doc_model` starts from the model of the example
/// project `lobby` as `atomos doc show` writes it (fuzz/README.md), so that
/// it starts from today's model and its claims: its seed held to the model,
/// blessed with `ATOMOS_BLESS=1`.
#[test]
fn the_fuzz_target_s_seed_is_lobby_s_model_as_it_is_written() {
    let (_, lobby) = example_projects()
        .into_iter()
        .find(|(name, _)| name == "lobby")
        .expect("the example project lobby");
    atomos_testkit::golden::held(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fuzz/corpus/read_doc_model/lobby-model.json"),
        model(&lobby, &[]),
    );
}

/// Verifies: REQ-DOCUMENT-9. Technique: metamorphic. Oracle: relation.
/// A second run of unchanged inputs: no clock, locale or order of a map
/// is read (decision 0314 §9).
#[test]
fn the_same_project_gives_the_same_model_to_the_byte() {
    let (_, path) = example_projects().into_iter().next().expect("an example");
    assert_eq!(model(&path, &[]), model(&path, &[]));
}

/// Verifies: REQ-DOCUMENT-4. Technique: metamorphic. Oracle: relation.
/// Q-358's design digest follows the design part, of which the title is
/// one input.
#[test]
fn a_changed_title_changes_the_design_digest_and_nothing_but_the_title() {
    let (name, path) = example_projects().into_iter().next().expect("an example");
    let at = Workspace::new(&format!("doc-title-{name}"));
    copied(&path, &at);
    let file = at.join(atomos_config::project::FILE);
    let written = std::fs::read_to_string(&file).expect("the project");
    let before = atomos_doc_model::read(&model(&at, &[])).expect("the model");
    let title = written
        .lines()
        .find(|line| line.starts_with("title: "))
        .expect("the project writes its title");
    std::fs::write(&file, written.replace(title, "title: Another title")).expect("written");
    let after = atomos_doc_model::read(&model(&at, &[])).expect("the model");
    assert_ne!(
        before.design_digest().expect("a digest"),
        after.design_digest().expect("a digest")
    );
    assert_eq!(after.design.control.title.as_text(), "Another title");
    assert_eq!(before.design.parts, after.design.parts);
}

/// The project of `docs/listings/` that does not say whose it is, by the
/// path ci/affected.py reads to run this target again when it changes.
const UNNAMED: &str = "../../docs/listings/refused/unnamed";

/// Verifies: REQ-DOCUMENT-6. Technique: partition. Oracle: specification.
/// A project that does not say whose it is, nor what, has no document: it
/// is refused as `atomos validate` refuses it, naming each fact unwritten
/// in its project's file, and nothing is answered.
#[test]
fn a_project_that_writes_no_organisation_and_no_title_has_no_document() {
    let project = Path::new(UNNAMED);
    let (succeeded, answered, said) = shown(project, &[]);
    assert!(!succeeded, "{said}");
    assert!(answered.is_empty(), "a model is answered: {said}");
    let file = project.join(atomos_config::project::FILE);
    for unwritten in ["organisation", "title"] {
        let refusal = format!(
            "error[choice-not-written]: {}: `{unwritten}` is not written",
            file.display()
        );
        assert!(said.contains(&refusal), "{refusal} is not said: {said}");
    }
}

/// A bill of materials of the machine `machine`, as `atomos build` writes
/// one: begun by the build's own record and written by its own writer.
fn bill(at: &Path, machine: &str) -> std::path::PathBuf {
    let config = atomos_config::recommended::alone(&format!("{machine}.atomos.yaml"), machine, "")
        .expect("a machine");
    let held =
        atomos_image::verity::write(&[7; atomos_image::verity::BLOCK], [1; 32]).expect("held");
    let version = "20261209t0130z";
    let moment = atomos_engine::moment::of_version(version).expect("a version");
    let record = atomos_engine::manifest::Manifest::of(
        &config,
        (moment, version),
        (b"MZ, the UKI", &held.verity),
        Vec::new(),
    );
    let file = at.join(format!("{machine}.cdx.json"));
    std::fs::write(&file, atomos_engine::sbom::cyclonedx(&record)).expect("the bill");
    file
}

/// Every component `bill` lists, each one within another counted: read by
/// another JSON reader than atomos's CycloneDX reader.
fn components(bill: &Path) -> usize {
    fn counted(components: &atomos_json::Value) -> usize {
        components.as_array().map_or(0, |listed| {
            listed
                .iter()
                .map(|component| 1 + counted(&component["components"]))
                .sum()
        })
    }
    let value: atomos_json::Value =
        atomos_json::from_slice(&std::fs::read(bill).expect("the bill")).expect("JSON");
    counted(&value["components"])
}

/// Verifies: REQ-DOCUMENT-8. Technique: partition. Oracle: specification.
/// The software inventory's source, the bills, present and absent:
/// nothing stated that is not built, no list of what is planned (decision
/// 0314 §1), and what is stated is the bill's own.
#[test]
fn a_part_whose_source_is_absent_is_not_in_the_model_and_nothing_names_its_absence() {
    let (name, path) = example_projects()
        .into_iter()
        .find(|(name, _)| name == "office")
        .expect("the office example");
    let without = model(&path, &[]);
    assert!(
        !parts(&without).contains(&"software_inventory".to_owned()),
        "{name}"
    );
    let text = String::from_utf8(without).expect("UTF-8");
    assert!(
        !text.contains("software_inventory"),
        "{name}: the model names the part"
    );
    let at = Workspace::new("doc-bill");
    let machine = "gw01";
    let bill = bill(&at, machine);
    let with = model(&path, &["--bill", bill.to_str().expect("UTF-8")]);
    assert_eq!(violations(&with), Vec::<String>::new());
    let value: atomos_json::Value = atomos_json::from_slice(&with).expect("JSON");
    let inventory = value["design"]["parts"]
        .as_array()
        .expect("the parts")
        .iter()
        .find_map(|part| part.get("software_inventory"))
        .expect("the software inventory");
    let bills = inventory["present"]["bills"].as_array().expect("the bills");
    assert_eq!(bills.len(), 1);
    assert_eq!(bills[0]["machine"], machine);
    assert_eq!(bills[0]["components"], components(&bill));
    assert_eq!(
        bills[0]["sha512"],
        hex::encode(atomos_cryptography::digest::content_sha512(
            &std::fs::read(&bill).expect("the bill")
        ))
    );
}

/// Verifies: REQ-DOCUMENT-9. Technique: partition. Oracle: specification.
/// A bill is of an image of the project, once.
#[test]
fn a_bill_of_no_machine_of_the_project_or_a_second_bill_of_one_is_refused() {
    let (_, path) = example_projects()
        .into_iter()
        .find(|(name, _)| name == "office")
        .expect("the office example");
    let at = Workspace::new("doc-foreign-bill");
    let foreign = bill(&at, "elsewhere");
    let (succeeded, answered, said) = shown(&path, &["--bill", foreign.to_str().expect("UTF-8")]);
    assert!(!succeeded && answered.is_empty(), "{said}");
    assert!(said.contains("no machine of the project"), "{said}");
    let own = bill(&at, "gw01");
    let twice = own.to_str().expect("UTF-8");
    let (succeeded, _, said) = shown(&path, &["--bill", twice, "--bill", twice]);
    assert!(!succeeded, "{said}");
    assert!(said.contains("a second bill of gw01"), "{said}");
}

/// Verifies: REQ-DOCUMENT-9. Technique: partition. Oracle: specification.
/// A file named as a bill is a CycloneDX bill of an image: one that is no
/// bill, and one that names no image, are refused, each by its file.
#[test]
fn a_file_that_is_no_bill_or_a_bill_of_no_image_is_refused() {
    let (_, path) = example_projects()
        .into_iter()
        .find(|(name, _)| name == "office")
        .expect("the office example");
    let at = Workspace::new("doc-no-bill");
    let other = at.join("other.json");
    std::fs::write(&other, b"{}").expect("the file");
    let (succeeded, answered, said) = shown(&path, &["--bill", other.to_str().expect("UTF-8")]);
    assert!(!succeeded && answered.is_empty(), "{said}");
    assert!(said.contains("other.json: no bill of materials"), "{said}");
    let bill = bill(&at, "gw01");
    let mut value: atomos_json::Value =
        atomos_json::from_slice(&std::fs::read(&bill).expect("the bill")).expect("JSON");
    let removed = value["metadata"]
        .as_object_mut()
        .and_then(|metadata| metadata.remove("component"));
    assert!(removed.is_some(), "the bill names its image");
    std::fs::write(&bill, atomos_json::to_vec(&value).expect("JSON")).expect("the bill");
    let (succeeded, _, said) = shown(&path, &["--bill", bill.to_str().expect("UTF-8")]);
    assert!(!succeeded, "{said}");
    assert!(
        said.contains("gw01.cdx.json: the bill names no image"),
        "{said}"
    );
}

/// Verifies: REQ-DOCUMENT-8, REQ-DOCUMENT-2. Technique: partition. Oracle: specification.
/// The emergency contacts' source is the project's file, which atomos
/// reads: a project that writes contacts has the part present with them,
/// one that writes none has it not applicable, with the reason (Q-461).
#[test]
fn the_emergency_contacts_are_present_where_written_and_not_applicable_where_none_is() {
    let found = example_projects();
    let part = |name: &str| {
        let (_, path) = found
            .iter()
            .find(|(example, _)| example == name)
            .expect("the example");
        let value: atomos_json::Value =
            atomos_json::from_slice(&model(path, &[])).expect("the model is JSON");
        value["design"]["parts"]
            .as_array()
            .expect("the parts")
            .iter()
            .find_map(|part| part.get("emergency_contacts").cloned())
            .expect("the emergency contacts' part")
    };
    let office = part("office");
    assert_eq!(
        office["present"]["contacts"][0]["duty"], "IT service desk",
        "{office}"
    );
    let lobby = part("lobby");
    assert_eq!(
        lobby,
        atomos_json::json!({"not_applicable": "the project names no emergency contact"})
    );
}

/// Verifies: REQ-DOCUMENT-5, REQ-DOCUMENT-23. Technique: partition. Oracle: specification.
/// An administrator admitted to the project, as `atomos admin init` admits
/// a person, is one more place the configuration names one: the model of
/// the project with them holds neither their name nor their mail, for it
/// says an administrator by their place among the project's alone (Q-489).
#[test]
fn an_administrator_s_name_and_mail_are_nowhere_in_the_model() {
    let (_, path) = example_projects()
        .into_iter()
        .find(|(name, _)| name == "office")
        .expect("the office example");
    let at = Workspace::new("doc-administrator");
    let project = at.join("office");
    copied(&path, &project);
    common::administrator::admitted_at(
        &common::administrator_key(&at),
        project.as_os_str(),
        common::PHRASE,
    );
    let file =
        std::fs::read_to_string(project.join(atomos_config::project::FILE)).expect("the project");
    assert!(
        file.contains("\nadministrators:\n") && file.contains("name: tester\n"),
        "the administrator admitted: {file}"
    );
    // A project with administrators has versions pushed to its machines,
    // so each writes the networks one may arrive on: as `atomos doc show`
    // proposes, the gateway's own network, and none for the file server.
    for (machine, reachable_from) in [("gw01", "[admin]"), ("files", "[]")] {
        let file = project.join(format!("{machine}.atomos.yaml"));
        let written = std::fs::read_to_string(&file).expect("the machine");
        std::fs::write(
            &file,
            format!("{written}updates: {{ reachable_from: {reachable_from} }}\n"),
        )
        .expect("written");
    }
    let model = String::from_utf8(model(&project, &[])).expect("UTF-8");
    assert!(!model.contains("tester"), "{model}");
}

proptest! {
    // Each case copies a project and runs the program twice; eight cases
    // reach every place a name is put with a new name each time, where the
    // tier's count would run the program hundreds of times for one rule.
    #![proptest_config(atomos_testkit::properties::with_cases(8))]

    /// Verifies: REQ-DOCUMENT-5. Technique: property. Oracle: specification.
    /// The canary written as an account's name -- the first of the
    /// machine's, so that claims about it name it in ids, paths and groups
    /// -- as an acknowledgement's reason and as the project's description:
    /// the model holds roles, machine names and duties, never a person's
    /// name (Q-489).
    #[test]
    fn a_person_s_name_written_anywhere_in_the_configuration_is_nowhere_in_the_model(
        canary in "[a-z]{10}",
    ) {
        let (_, path) = example_projects()
            .into_iter()
            .find(|(name, _)| name == "office")
            .expect("the office example");
        let at = Workspace::new("doc-canary");
        copied(&path, &at);
        let project = at.join(atomos_config::project::FILE);
        let written = std::fs::read_to_string(&project).expect("the project");
        std::fs::write(
            &project,
            written.replacen("description: The Berlin office", &format!("description: {canary}"), 1),
        )
        .expect("written");
        let machine = at.join("gw01.atomos.yaml");
        let written = std::fs::read_to_string(&machine).expect("the machine");
        let accounts = "users:\n  - name: nick\n";
        let because = "    because: the office has no machine that holds backups yet;";
        proptest::prop_assert!(written.contains(accounts) && written.contains(because));
        std::fs::write(
            &machine,
            written
                .replacen(
                    accounts,
                    &format!("users:\n  - name: {canary}\n    shell: /bin/bash\n    service: false\n  - name: nick\n"),
                    1,
                )
                .replacen(because, &format!("    because: {canary} says the office has no machine that holds backups yet;"), 1),
        )
        .expect("written");
        let model = String::from_utf8(model(&at, &[])).expect("UTF-8");
        proptest::prop_assert!(!model.contains(&canary), "{}", canary);
        proptest::prop_assert!(model.contains("account-1"));
    }
}

/// The part of `model` named `word`, present.
fn present<'a>(model: &'a atomos_json::Value, word: &str) -> &'a atomos_json::Value {
    model["design"]["parts"]
        .as_array()
        .expect("the parts")
        .iter()
        .find_map(|part| part.get(word))
        .unwrap_or_else(|| panic!("no {word}"))
        .get("present")
        .unwrap_or_else(|| panic!("{word} not present"))
}

/// The shortfall of `requirement` among `short_of`.
fn shortfall_of<'a>(
    short_of: &'a [atomos_json::Value],
    requirement: &str,
) -> &'a atomos_json::Value {
    short_of
        .iter()
        .find(|shortfall| shortfall["requirement"] == requirement)
        .unwrap_or_else(|| panic!("{requirement} not short of its target"))
}

/// The office's zones as the document gives them, the private network's
/// target SL 3 and the others' none: each foundational requirement below
/// the target named with its level and what holds it there, and the known
/// values read by hand.
fn zones_beside_their_targets(zones: &[atomos_json::Value]) {
    let private = zones
        .iter()
        .find(|zone| zone["network"] == "private")
        .expect("the private network");
    assert_eq!(private["target"]["present"], 3);
    // FR n is the n-th foundational requirement: its word in the model,
    // its level in the zone's capability, and its system requirements SR n.m.
    let words = atomos_doc_model::Foundational::ALL.map(atomos_doc_model::Foundational::word);
    let capability = private["capability"].as_object().expect("the capability");
    assert_eq!(capability.len(), 7);
    let below: Vec<(&str, i64)> = words
        .iter()
        .map(|word| (*word, capability[*word].as_i64().expect("a level")))
        .filter(|(_, level)| *level < 3)
        .collect();
    let short_of = private["short_of"]["of"]
        .as_array()
        .expect("short of its target");
    let short: Vec<(&str, i64)> = short_of
        .iter()
        .map(|short| {
            (
                short["requirement"]
                    .as_str()
                    .expect("a foundational requirement"),
                short["level"].as_i64().expect("a level"),
            )
        })
        .collect();
    assert_eq!(short, below);
    assert!(
        !short.is_empty(),
        "no zone of atomos reaches SL 3 everywhere"
    );
    for shortfall in short_of {
        let number = words
            .iter()
            .position(|word| shortfall["requirement"] == *word)
            .expect("a foundational requirement")
            + 1;
        let held_by = shortfall["held_by"].as_array().expect("what holds it");
        assert!(!held_by.is_empty(), "{shortfall:?}");
        for requirement in held_by {
            let requirement = requirement.as_str().expect("SR n.m");
            assert!(
                requirement.starts_with(&format!("SR {number}.")),
                "{requirement} holds FR {number}"
            );
        }
    }
    // Known values, read by hand from the office and the rows: SR 1.7 is
    // never met, so FR 1 is at SL 0 on every zone; gw01 provides the private
    // network, segmenting it and guarding its boundary, and every machine
    // on it is confined, so FR 5 is at SL 1 there, held below SL 3 by
    // SR 5.1 (physical segmentation, never met), SR 5.2 and SR 5.3 (each at
    // SL 2); no machine of the office provides the external network, so FR 5
    // is at SL 0 there.
    let flow = shortfall_of(short_of, "restricted_data_flow");
    assert_eq!(capability["restricted_data_flow"], 1);
    assert_eq!(
        flow["held_by"],
        atomos_json::json!(["SR 5.1", "SR 5.2", "SR 5.3"])
    );
    let external = zones
        .iter()
        .find(|zone| zone["network"] == "external")
        .expect("the external network");
    assert_eq!(external["capability"]["restricted_data_flow"], 0);
    for zone in zones {
        assert_eq!(
            zone["capability"]["identification_and_authentication_control"], 0,
            "{zone:?}"
        );
    }
    for zone in zones.iter().filter(|zone| zone["network"] != "private") {
        assert!(zone["target"]["not_applicable"].is_string(), "{zone:?}");
        assert!(zone["short_of"]["none"].is_string(), "{zone:?}");
    }
}

/// Verifies: REQ-COMPLIANCE-27, REQ-COMPLIANCE-22. Technique: partition (a
/// zone whose asset owner set a target and zones without; every framework;
/// every point of the GDPR's view). Oracle: specification -- the one data
/// set of `atomos-compliance`, each framework's rows as they stand, and
/// IEC 62443-3-2's comparison of a zone's target with its capability: each
/// foundational requirement below the target named with its level and the
/// system requirements that hold it there, a zone without a target said to
/// have none; and known values read by hand from the office's networks.
///
/// Class: P.
#[test]
fn the_compliance_mappings_hold_every_framework_and_each_zone_beside_its_target() {
    let (_, path) = example_projects()
        .into_iter()
        .find(|(name, _)| name == "office")
        .expect("the office example");
    let at = Workspace::new("doc-mappings");
    copied(&path, &at);
    let file = at.join(atomos_config::project::FILE);
    let written = std::fs::read_to_string(&file).expect("the project");
    let targeted = "  - name: private\n";
    assert!(written.contains(targeted), "the office's private network");
    std::fs::write(
        &file,
        written.replacen(
            targeted,
            &format!("{targeted}    target_security_level: 3\n"),
            1,
        ),
    )
    .expect("written");
    let model = model(&at, &[]);
    assert_eq!(violations(&model), Vec::<String>::new());
    let value: atomos_json::Value = atomos_json::from_slice(&model).expect("JSON");
    let mappings = present(&value, "compliance_mappings");
    let frameworks = mappings["frameworks"].as_array().expect("the frameworks");
    let words: Vec<&str> = frameworks
        .iter()
        .map(|framework| framework["framework"].as_str().expect("a name"))
        .collect();
    assert_eq!(
        words,
        atomos_compliance::Framework::ALL.map(atomos_compliance::Framework::word)
    );
    for (framework, written) in atomos_compliance::Framework::ALL
        .into_iter()
        .zip(frameworks)
    {
        let held = atomos_compliance::rows()
            .filter(|row| row.requirement.framework() == framework)
            .count();
        assert_eq!(
            written["rows"].as_array().expect("the rows").len(),
            held,
            "{}",
            framework.word()
        );
    }
    let zones = mappings["zones"]["of"].as_array().expect("the zones");
    zones_beside_their_targets(zones);
    let points: Vec<&str> = mappings["privacy"]
        .as_array()
        .expect("the GDPR's measures")
        .iter()
        .map(|measure| measure["point"].as_str().expect("a point"))
        .collect();
    assert_eq!(points, ["32(1)(a)", "32(1)(b)", "32(1)(c)", "32(1)(d)"]);
}
