// SPDX-License-Identifier: Apache-2.0

//! The reader of CycloneDX held to CycloneDX's own examples: every document
//! of the specification's test resources for 1.7 that it calls valid is
//! read, as a third party's, and what the reader takes of the examples that
//! carry what it reads is what they say. The examples are the
//! specification's own verdicts, not a second implementation: those
//! `atomos-cyclonedx` pins (decision 0119), read where it pins them, the
//! valid ones, each held to its hash by the `SHA256SUMS` beside them.

use std::path::Path;
use std::time::SystemTime;

use atomos_security_documents::cyclonedx::{self, Document, Error, Target};
use atomos_security_documents::evidence::{Digest, Reference, Writer};
use atomos_security_documents::statement::{Justification, Status};

/// The directory the examples are in: `atomos-cyclonedx`'s, which pins
/// them.
const EXAMPLES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../atomos-cyclonedx/data/examples"
);

/// The example `name`, its bytes.
fn example(name: &str) -> Vec<u8> {
    std::fs::read(Path::new(EXAMPLES).join(name))
        .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)))
}

/// The example `name`, read as a third party's.
fn read(name: &str) -> Result<Document, Error> {
    cyclonedx::read(&example(name)).and_then(|read| read.attributed(Writer::ThirdParty))
}

#[test]
fn every_example_cyclonedx_calls_valid_is_read() {
    // Requirement: the reader reads every valid CycloneDX 1.7 document
    // (decision 0281, R2). Technique: conformance, the specification's own
    // corpus. Oracle: the specification's verdict "valid".
    let pinned = include_str!("../../atomos-cyclonedx/data/examples/SHA256SUMS");
    let mut read_all = 0;
    for line in pinned.lines() {
        let (hash, name) = line.split_once("  ").unwrap_or_else(|| panic!("{line}"));
        if !name.starts_with("valid-") {
            continue;
        }
        let bytes = example(name);
        assert_eq!(
            Digest::of(&bytes).to_string(),
            hash,
            "{name} is not the example CycloneDX published"
        );
        let document =
            read(name).unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
        assert_eq!(document.origin.sha256, Digest::of(&bytes));
        read_all += 1;
    }
    let valid = std::fs::read_dir(EXAMPLES)
        .expect("the examples")
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().starts_with("valid-"))
        .count();
    assert_eq!(
        read_all, valid,
        "every valid example is pinned, and every one was read"
    );
    assert!(read_all > 0, "the examples are there");
}

#[test]
fn the_example_of_a_vulnerability_is_read_as_it_says() {
    // Requirement: a VDR/VEX's members are read as written (decision 0281,
    // R1, R2). Technique: conformance. Oracle: valid-vulnerability-1.7.json,
    // read by hand.
    let document = read("valid-vulnerability-1.7.json").expect("the example");
    let vulnerability = &document.vulnerabilities[0];
    assert_eq!(
        vulnerability.id.as_deref(),
        Some("SNYK-JAVA-COMFASTERXMLJACKSONCORE-32111")
    );
    assert_eq!(vulnerability.source.as_deref(), Some("Snyk"));
    assert_eq!(vulnerability.aliases, ["CVE-2018-7489"]);
    assert_eq!(vulnerability.ratings[0].score.as_deref(), Some("9.8"));
    assert_eq!(vulnerability.ratings[0].method.as_deref(), Some("CVSSv3"));
    let statement = vulnerability.statement.as_ref().expect("its analysis");
    assert_eq!(
        (statement.status, statement.justification),
        (
            Status::NotAffected,
            Some(Justification::VulnerableCodeNotInExecutePath)
        )
    );
    assert_eq!(
        vulnerability
            .analysis
            .as_ref()
            .map(|analysis| analysis.response.len()),
        Some(2)
    );
    let digest = document.origin.sha256;
    assert_eq!(
        vulnerability.affects[0].target,
        Target::Local(Reference::Namespaced {
            document: digest,
            local: "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.9.4".to_owned()
        })
    );
    assert_eq!(vulnerability.affects[0].versions.len(), 3);
    assert_eq!(
        vulnerability
            .properties
            .iter()
            .map(|property| property.name.as_str())
            .collect::<Vec<_>>(),
        ["Foo", "Foo", "Foo", "Bar"]
    );
}

#[test]
fn the_examples_of_metadata_services_and_dependencies_are_read_as_they_say() {
    // Requirement: metadata, services and dependencies are read as written
    // (decision 0281, R2). Technique: conformance. Oracle: the examples,
    // read by hand.
    let services = read("valid-service-1.7.json").expect("the example");
    assert_eq!(
        services
            .services
            .iter()
            .map(|service| (
                service.name.as_str(),
                service.authenticated,
                service.endpoints.len()
            ))
            .collect::<Vec<_>>(),
        [("Stock ticker service", Some(true), 2)]
    );
    let dependencies = read("valid-dependency-1.7.json").expect("the example");
    assert_eq!(
        dependencies
            .dependencies
            .iter()
            .map(|dependency| dependency.depends_on.len())
            .collect::<Vec<_>>(),
        [0, 1]
    );
    let timestamp = read("valid-metadata-timestamp-1.7.json").expect("the example");
    assert_eq!(
        timestamp.origin.moment,
        Some(
            "2020-04-13T20:20:39Z"
                .parse::<jiff::Timestamp>()
                .ok()
                .and_then(|moment| SystemTime::try_from(moment).ok())
                .expect("a moment")
        )
    );
    let author = read("valid-metadata-author-1.7.json").expect("the example");
    assert_eq!(author.origin.authors.len(), 1, "declared, by name");
    let supplier = read("valid-metadata-supplier-1.7.json").expect("the example");
    assert_eq!(supplier.origin.supplier.as_deref(), Some("Acme, Inc."));
    let lifecycle = read("valid-metadata-lifecycle-1.7.json").expect("the example");
    assert_eq!(
        lifecycle.lifecycles,
        ["build", "post-build", "platform-integration-testing"]
    );
    let hashes = read("valid-component-hashes-1.7.json").expect("the example");
    assert_eq!(hashes.components[0].hashes.len(), 12);
    assert_eq!(
        hashes.components[0].sha256().map(str::len),
        Some(64),
        "the SHA-256 among twelve"
    );
    let patch = read("valid-patch-1.7.json").expect("the example");
    assert!(
        patch
            .components
            .iter()
            .flat_map(|component| &component.ancestors)
            .all(|ancestor| ancestor.relation == cyclonedx::Relation::Derived)
    );
}
