// SPDX-License-Identifier: Apache-2.0

//! CycloneDX's schema as published, held to CycloneDX's own examples: every
//! document of the specification's test resources for 1.7 that it calls
//! valid holds to the schema, and every one it calls invalid is refused for
//! the defect it is named for, where that defect stands. The
//! examples are what make the checker right, not a second implementation:
//! they are the specification's own verdicts, each document pinned by its
//! hash, as the schema is.
//!
//! The examples are `tools/src/test/resources/1.7/` of
//! <https://github.com/CycloneDX/specification> at the tag `1.7.2`,
//! unchanged (Apache-2.0), each checked against the Git object it is there
//! when it was taken; `SHA256SUMS` beside them holds them to that.

use std::path::Path;

/// The directory the examples are in.
const EXAMPLES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/examples");

/// The SHA-256 of `bytes`, in hexadecimal.
fn sha256(bytes: &[u8]) -> String {
    atomos_hexadecimal::encode(atomos_cryptography::digest::sha256(bytes))
}

/// Every line of a `SHA256SUMS` text, as the file each names and its hash.
fn sums(text: &str) -> Vec<(&str, &str)> {
    text.lines()
        .map(|line| {
            let (hash, name) = line.split_once("  ").unwrap_or_else(|| panic!("{line}"));
            (name, hash)
        })
        .collect()
}

#[test]
fn the_schema_in_data_is_the_one_cyclonedx_published() {
    let pinned = sums(include_str!("../data/SHA256SUMS"));
    assert_eq!(pinned.len(), atomos_cyclonedx::FILES.len());
    for (name, text) in atomos_cyclonedx::FILES {
        let hash = pinned
            .iter()
            .find(|(pinned, _)| *pinned == name)
            .map_or_else(
                || panic!("SHA256SUMS has no line for {name}"),
                |(_, hash)| *hash,
            );
        assert_eq!(
            sha256(text.as_bytes()),
            hash,
            "{name} is not the file CycloneDX published"
        );
    }
    assert_eq!(
        atomos_cyclonedx::FILES[0].0,
        format!("bom-{}.schema.json", atomos_cyclonedx::VERSION),
        "the version said and the schema read are one"
    );
}

/// Each example CycloneDX calls invalid, where in it the defect the example
/// is named for stands, and the keyword that finds it: an invalid document
/// refused for another reason than its own would pass a test that asks
/// only whether it is refused.
const DEFECTS: [(&str, &str, &str); 29] = [
    ("invalid-bomformat-1.7.json", "/bomFormat", "enum"),
    ("invalid-citations-1.7.json", "/citations/0", "anyOf"),
    (
        "invalid-component-external-version-and-range.json",
        "/components/0",
        "not",
    ),
    (
        "invalid-component-ref-1.7.json",
        "/components/1/bom-ref",
        "minLength",
    ),
    (
        "invalid-component-swid-1.7.json",
        "/components/0/swid",
        "required",
    ),
    (
        "invalid-component-type-1.7.json",
        "/components/0/type",
        "enum",
    ),
    (
        "invalid-component-versionRange-non-external-explicit.json",
        "/components/0",
        "not",
    ),
    (
        "invalid-component-versionRange-non-external-implicit.json",
        "/components/0",
        "not",
    ),
    ("invalid-dependency-1.7.json", "/dependencies/0", "required"),
    (
        "invalid-empty-component-1.7.json",
        "/components/0",
        "required",
    ),
    (
        "invalid-hash-alg-1.7.json",
        "/components/0/hashes/0/alg",
        "enum",
    ),
    (
        "invalid-hash-md5-1.7.json",
        "/components/0/hashes/0/content",
        "pattern",
    ),
    (
        "invalid-hash-sha1-1.7.json",
        "/components/0/hashes/1/content",
        "pattern",
    ),
    (
        "invalid-hash-sha256-1.7.json",
        "/components/0/hashes/2/content",
        "pattern",
    ),
    (
        "invalid-hash-sha512-1.7.json",
        "/components/0/hashes/3/content",
        "pattern",
    ),
    (
        "invalid-issue-type-1.7.json",
        "/components/0/pedigree/patches/0/resolves/0/type",
        "enum",
    ),
    (
        "invalid-license-choice-1.7.json",
        "/components/0/licenses/0",
        "oneOf",
    ),
    (
        "invalid-license-encoding-1.7.json",
        "/components/0/licenses/0",
        "oneOf",
    ),
    (
        "invalid-license-id-1.7.json",
        "/components/0/licenses/0",
        "oneOf",
    ),
    (
        "invalid-license-missing-id-and-name-1.7.json",
        "/components/0/licenses/0",
        "oneOf",
    ),
    (
        "invalid-metadata-distribution-1.7.json",
        "/metadata/distribution",
        "false",
    ),
    (
        "invalid-metadata-license-1.7.json",
        "/metadata/licenses/0",
        "oneOf",
    ),
    (
        "invalid-metadata-timestamp-1.7.json",
        "/metadata/timestamp",
        "format",
    ),
    (
        "invalid-missing-component-type-1.7.json",
        "/components/0",
        "required",
    ),
    (
        "invalid-patch-type-1.7.json",
        "/components/0/pedigree/patches/0/type",
        "enum",
    ),
    (
        "invalid-properties-1.7.json",
        "/components/0/properties/0",
        "required",
    ),
    ("invalid-scope-1.7.json", "/components/0/scope", "enum"),
    ("invalid-serialnumber-1.7.json", "/serialNumber", "pattern"),
    (
        "invalid-service-data-1.7.json",
        "/services/0/data/0/flow",
        "enum",
    ),
];

/// Every example, by its name, pinned and read.
fn examples() -> Vec<(String, serde_json::Value)> {
    let pinned = sums(include_str!("fixtures/examples/SHA256SUMS"));
    let mut names: Vec<String> = std::fs::read_dir(EXAMPLES)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .map(|entry| {
            entry
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| {
            Path::new(name)
                .extension()
                .is_some_and(|extension| extension == "json")
        })
        .collect();
    names.sort();
    assert_eq!(
        names.len(),
        pinned.len(),
        "an example without its pin, or a pin without its example"
    );
    names
        .into_iter()
        .map(|name| {
            let bytes = std::fs::read(Path::new(EXAMPLES).join(&name))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let hash = pinned
                .iter()
                .find(|(pinned, _)| *pinned == name)
                .map_or_else(
                    || panic!("SHA256SUMS has no line for {name}"),
                    |(_, hash)| *hash,
                );
            assert_eq!(
                sha256(&bytes),
                hash,
                "{name} is not the example CycloneDX published"
            );
            let document = serde_json::from_slice(&bytes)
                .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
            (name, document)
        })
        .collect()
}

#[test]
fn every_example_cyclonedx_calls_valid_holds_and_every_invalid_one_does_not() {
    let schema = atomos_cyclonedx::published()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut wrong = Vec::new();
    let (mut valid, mut invalid) = (0, 0);
    for (name, document) in examples() {
        let violations = schema
            .violations(&document)
            .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
        if name.starts_with("valid-") {
            valid += 1;
            if !violations.is_empty() {
                let said: Vec<String> = violations.iter().map(ToString::to_string).collect();
                wrong.push(format!(
                    "{name} is valid, and was refused:\n  {}",
                    said.join("\n  ")
                ));
            }
        } else {
            assert!(name.starts_with("invalid-"), "{name} says no verdict");
            invalid += 1;
            let defect = DEFECTS
                .iter()
                .find(|(example, _, _)| *example == name)
                .map(|(_, instance, keyword)| (*instance, *keyword));
            let found = defect.is_some_and(|(instance, keyword)| {
                violations
                    .iter()
                    .any(|violation| violation.instance == instance && violation.keyword == keyword)
            });
            if !found {
                let said: Vec<String> = violations.iter().map(ToString::to_string).collect();
                wrong.push(format!(
                    "{name} is invalid, and was not refused for {defect:?}:\n  {}",
                    said.join("\n  ")
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert_eq!((valid, invalid), (61, 29), "every example of 1.7.2");
}
