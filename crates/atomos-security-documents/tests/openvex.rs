// SPDX-License-Identifier: Apache-2.0

//! The reader of OpenVEX held to OpenVEX's own examples (decision 0281,
//! R2): the documents of the specification at v0.2.0 that are JSON as
//! published are read as they say, and those that are not are refused as
//! no JSON; the reference implementation's test documents of 0.2.0 are
//! read, and those of the forms 0.2.0 does not write are refused, each for
//! what it lacks. Each is held to its hash by the `SHA256SUMS` beside them
//! in `tests/fixtures/openvex/`, as taken on 2026-12-26:
//! - `specification-*.json`: the JSON examples of
//!   <https://github.com/openvex/spec/blob/v0.2.0/OPENVEX-SPEC.md> (its
//!   SHA-256 `2abdc5d06f2254fea39830e23e482c65d1631e9564a259dd884559a4a21ce330`),
//!   in its order: the minimal document (`minimal`), the first and the
//!   second of "Updating Statements with Inherited Data" (`inheritance`,
//!   `updated`), and the closing "Example" (`example`) -- the last two with
//!   commas JSON does not allow, as published;
//! - `go-vex-*.json`: `pkg/vex/testdata/` of
//!   <https://github.com/openvex/go-vex> at its `main` branch: `v0.2.0.json`,
//!   `v020-1.vex.json` (a document with neither the document's timestamp
//!   nor its version, which 0.2.0 requires) and `v0.0.1.json` (the form
//!   before 0.2.0).
//!
//! Two depart from what was published in one field, as the repository
//! holds no e-mail address: the `author` of `go-vex-v0.2.0.json` and of
//! `specification-example.json` is the name alone, its address taken out.
//!
//! OpenVEX's JSON Schema (`openvex_json_schema_0.2.0.json`) is not held
//! here: it is written to JSON Schema 2020-12 (`$defs`, the format `iri`),
//! and the one checker atomos's tests hold documents to schemas with is
//! CycloneDX's, the part of draft 7 CycloneDX uses (decision 0119). Its
//! rules are the reader's own tests' oracle instead.

use std::path::Path;
use std::time::SystemTime;

use atomos_security_documents::evidence::{Authorship, Digest, Format, Writer};
use atomos_security_documents::openvex::{self, Document, Error};
use atomos_security_documents::statement::{Justification, Status};

/// The directory the examples are pinned in.
const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/openvex");

/// The example `name`, its bytes, held to its pinned hash.
fn fixture(name: &str) -> Vec<u8> {
    let bytes = std::fs::read(Path::new(FIXTURES).join(name))
        .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
    let pinned = include_str!("fixtures/openvex/SHA256SUMS");
    let hash = pinned
        .lines()
        .find_map(|line| {
            line.split_once("  ")
                .filter(|(_, file)| *file == name)
                .map(|(hash, _)| hash)
        })
        .unwrap_or_else(|| panic!("{name} is pinned"));
    assert_eq!(
        Digest::of(&bytes).to_string(),
        hash,
        "{name} is not the document as published"
    );
    bytes
}

/// The example `name`, read.
fn read_fixture(name: &str) -> Result<Document, Error> {
    openvex::read(&fixture(name))
}

/// The moment RFC 3339's `text` names.
fn at(text: &str) -> SystemTime {
    SystemTime::try_from(text.parse::<jiff::Timestamp>().expect("a moment")).expect("in range")
}

#[test]
fn every_example_is_pinned_and_judged() {
    // Requirement: the examples the reader is held to are the published
    // ones (decision 0281, R2). Technique: conformance, every pinned file.
    // Oracle: the pinned hashes, and the directory's files.
    let pinned = include_str!("fixtures/openvex/SHA256SUMS");
    let names: Vec<&str> = pinned
        .lines()
        .filter_map(|line| line.split_once("  ").map(|(_, name)| name))
        .collect();
    let mut found: Vec<String> = std::fs::read_dir(FIXTURES)
        .expect("the examples")
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name != "SHA256SUMS")
        .collect();
    found.sort();
    let mut sorted = names.clone();
    sorted.sort_unstable();
    assert_eq!(found, sorted, "every example is pinned");
    for name in names {
        let _ = fixture(name);
    }
}

#[test]
fn the_specification_s_minimal_document_is_read_as_it_says() {
    // Requirement: a document of OpenVEX 0.2.0 is read whole: its origin
    // a third party's, its statements with their products (decision 0281,
    // R1, R2). Technique: conformance. Oracle: the specification's minimal
    // document, read by hand.
    let bytes = fixture("specification-minimal.json");
    let document = openvex::read(&bytes).expect("the example");
    assert_eq!(
        document.origin.format,
        Format::OpenVex {
            version: "0.2.0".to_owned()
        }
    );
    assert_eq!(document.origin.sha256, Digest::of(&bytes));
    assert_eq!(document.origin.writer, Writer::ThirdParty);
    assert_eq!(document.origin.authorship, Authorship::Unverified);
    assert_eq!(document.origin.authors, ["Wolfi J Inkinson"]);
    assert_eq!(
        document.origin.moment,
        Some(at("2023-01-08T18:02:03.647787998-06:00"))
    );
    assert_eq!(
        document.id,
        "https://openvex.dev/docs/example/vex-9fb3463de1b57"
    );
    assert_eq!(document.version, 1);
    assert_eq!(document.role.as_deref(), Some("Document Creator"));
    let [statement] = document.statements.as_slice() else {
        panic!("one statement");
    };
    assert_eq!(statement.vulnerability.name, "CVE-2023-12345");
    assert_eq!(statement.statement.status, Status::Fixed);
    assert_eq!(statement.statement.justification, None);
    assert_eq!(statement.moment, at("2023-01-08T18:02:03.647787998-06:00"));
    let architectures: Vec<&str> = statement
        .products
        .iter()
        .map(|product| {
            let purl = product.identity.purl.as_ref().expect("a package URL");
            assert_eq!(
                (
                    purl.kind.as_str(),
                    purl.namespace.as_slice(),
                    purl.name.as_str()
                ),
                ("apk", ["wolfi".to_owned()].as_slice(), "git")
            );
            purl.qualifiers["arch"].as_str()
        })
        .collect();
    assert_eq!(architectures, ["armv7", "x86_64"]);
}

#[test]
fn a_statement_s_moment_is_its_own_or_the_document_s() {
    // Requirement: a statement's timestamp overrides the document's, which
    // it takes where it names none (OpenVEX 0.2.0, "Inheritance Flow").
    // Technique: conformance. Oracle: the specification's first document of
    // "Updating Statements with Inherited Data", whose statement names no
    // timestamp, and the reference implementation's 0.2.0 document.
    let document = read_fixture("specification-inheritance.json").expect("the example");
    assert_eq!(
        document.statements[0].moment,
        at("2023-01-08T18:02:03-06:00")
    );
    assert_eq!(
        document.statements[0].statement.status,
        Status::UnderInvestigation
    );
    let document = read_fixture("go-vex-v0.2.0.json").expect("the example");
    assert_eq!(document.statements.len(), 5);
    let not_affected = &document.statements[3];
    assert_eq!(not_affected.vulnerability.name, "CVE-2023-3446");
    assert_eq!(
        (
            not_affected.statement.status,
            not_affected.statement.justification
        ),
        (
            Status::NotAffected,
            Some(Justification::VulnerableCodeNotPresent)
        )
    );
    assert_eq!(
        not_affected.impact.as_deref(),
        Some("affected functions were removed before packaging")
    );
    let product = &not_affected.products[0];
    let image = product.identity.purl.as_ref().expect("the image");
    assert_eq!(
        (image.kind.as_str(), image.name.as_str()),
        ("oci", "alpine")
    );
    assert_eq!(
        image.version.as_deref(),
        Some("sha256:124c7d2707904eea7431fffe91522a01e5a861a624ee31d03372cc1d138a3126")
    );
    let subcomponents: Vec<&str> = product
        .subcomponents
        .iter()
        .filter_map(|subcomponent| subcomponent.purl.as_ref())
        .map(|purl| purl.name.as_str())
        .collect();
    assert_eq!(subcomponents, ["libssl3", "libcrypto3"]);
    for statement in &document.statements {
        assert_eq!(statement.moment, at("2023-07-17T18:28:47.696004345-06:00"));
    }
}

#[test]
fn the_examples_published_with_commas_json_forbids_are_refused_as_no_json() {
    // Requirement: what is no JSON is refused, whoever published it
    // (decision 0281, R2). Technique: conformance, the specification's own
    // malformed examples. Oracle: RFC 8259, which allows no trailing comma
    // and requires one between members.
    for name in ["specification-updated.json", "specification-example.json"] {
        assert!(
            matches!(read_fixture(name), Err(Error::Unread { .. })),
            "{name}: {:?}",
            read_fixture(name)
        );
    }
}

#[test]
fn the_forms_0_2_0_does_not_write_are_refused_for_what_they_lack() {
    // Requirement: a document is held to what OpenVEX 0.2.0 requires
    // (decision 0281, R2). Technique: conformance, the reference
    // implementation's documents of other forms. Oracle: 0.2.0's required
    // members, and the `@context` of 0.0.1.
    assert_eq!(
        read_fixture("go-vex-v020-1.vex.json").err(),
        Some(Error::Missing("timestamp"))
    );
    assert_eq!(
        read_fixture("go-vex-v0.0.1.json").err(),
        Some(Error::Context("https://openvex.dev/ns/v0.0.1".to_owned()))
    );
}
