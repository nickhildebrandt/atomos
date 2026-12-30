// SPDX-License-Identifier: Apache-2.0

//! The checker's dialect JSON Schema 2020-12 held to JSON Schema's own
//! verdicts: every test of the official test suite's cases for the
//! keywords the release document's schema uses (decision 0314) -- `type`,
//! `required`, `properties`, `additionalProperties`, `pattern`, `$ref` and
//! `$defs`, `oneOf`, `minItems`, `items`, `minimum`, `maximum`, `enum`,
//! `const` --
//! whose schema the checker reads ends in the verdict the suite gives it.
//! As CycloneDX's own examples make the checker right for draft 7 (decision
//! 0119, point 6), the suite's verdicts make it right for 2020-12: not a
//! second implementation, the specification's own test data.
//!
//! The cases are `tests/draft2020-12/` of
//! <https://github.com/json-schema-org/JSON-Schema-Test-Suite> at the tag
//! `Test-JSON-Schema-Acceptance-1.041` (commit 245a45abc901), under the
//! suite's MIT licence, `LICENSE` beside them; `SHA256SUMS` holds each
//! file to its hash. The repository's text is held to ASCII letters
//! (CONTRIBUTING §1), so the four files that held letters beyond ASCII
//! keep them escaped as JSON escapes them, `\u00e1`, the same JSON: the
//! published files' SHA-256 are `additionalProperties.json`
//! b96bd533416386ac6421737b48c5c072870ab5dbea910585e9e8fa6305c7ca91,
//! `const.json` 83a148d2589cbd211e7e64b31763290f8869d763f513de4658e8d25f0fcc025e,
//! `enum.json` 1abe7eb883bde4a78c62f08e484e16f32b72ca5c1be725aa54d85cc4546b5031
//! and `pattern.json`
//! 60713a3b01957fad54f00ab30b378463b3e07b35242c945a9325f8d6ae7080fc.
//!
//! A case whose schema uses a keyword the checker does not hold, or a
//! reference outside its documents, is refused when it is read -- the
//! checker refuses every keyword it does not hold, which is its design --
//! and its tests are not run; how many of each file's tests are held, and
//! how many cases are refused, is written below, so that a change of
//! either is seen.

use atomos_json::Value;

/// The directory the suite's files are in.
const SUITE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/json-schema-test-suite"
);

/// The dialect a case's schema that names none is read in, as a runner of
/// the suite's `draft2020-12` directory gives it.
const DIALECT: &str = "https://json-schema.org/draft/2020-12/schema";

/// Each file of the suite taken: how many of its tests the checker holds
/// to their verdicts, and how many of its cases it refuses to read.
const FILES: [(&str, usize, usize); 13] = [
    ("additionalProperties.json", 8, 4),
    ("const.json", 54, 0),
    ("enum.json", 47, 1),
    ("items.json", 12, 5),
    ("maximum.json", 8, 0),
    ("minItems.json", 6, 0),
    ("minimum.json", 11, 0),
    ("oneOf.json", 27, 0),
    ("pattern.json", 9, 1),
    ("properties.json", 20, 1),
    ("ref.json", 43, 17),
    ("required.json", 18, 0),
    ("type.json", 80, 0),
];

/// The file `name` of the suite, held to its line of `SHA256SUMS`.
fn pinned(name: &str) -> Vec<u8> {
    let sums = std::fs::read_to_string(format!("{SUITE}/SHA256SUMS")).expect("the sums");
    let hash = sums
        .lines()
        .find_map(|line| {
            line.split_once("  ")
                .filter(|(_, named)| *named == name)
                .map(|(hash, _)| hash.to_owned())
        })
        .unwrap_or_else(|| panic!("SHA256SUMS has no line for {name}"));
    let bytes = std::fs::read(format!("{SUITE}/{name}")).expect("the file");
    assert_eq!(
        atomos_hexadecimal::encode(atomos_cryptography::digest::content(&bytes)),
        hash,
        "{name} is not the file pinned"
    );
    bytes
}

/// What the checker made of one file: the tests it held, each verdict that
/// differs from the suite's, and each case it refused, with why.
#[derive(Debug, Default)]
struct Judged {
    /// The tests held to their verdicts.
    held: usize,
    /// Each test whose verdict differs: the case's, the test's description.
    wrong: Vec<String>,
    /// Each case refused: its description and the refusal.
    refused: Vec<String>,
}

/// The cases of the file `name`, each judged.
fn judged(name: &str) -> Judged {
    let cases: Value = atomos_json::from_slice(&pinned(name)).expect("the suite's JSON");
    let mut judged = Judged::default();
    for case in cases.as_array().expect("a list of cases") {
        let described = case["description"].as_str().expect("a description");
        let mut schema = case["schema"].clone();
        if let Value::Object(members) = &mut schema {
            members
                .entry("$schema")
                .or_insert_with(|| Value::String(DIALECT.to_owned()));
        }
        let checker = match atomos_cyclonedx::read(&schema.to_string(), &[]) {
            Ok(checker) => checker,
            Err(refused) => {
                judged
                    .refused
                    .push(format!("{described}: {}", atomos_error::said(&refused)));
                continue;
            }
        };
        for test in case["tests"].as_array().expect("its tests") {
            let valid = test["valid"].as_bool().expect("a verdict");
            let violations = checker
                .violations(&test["data"])
                .unwrap_or_else(|exhausted| {
                    panic!("{described}: {}", atomos_error::said(&exhausted))
                });
            if violations.is_empty() == valid {
                judged.held += 1;
            } else {
                judged.wrong.push(format!(
                    "{described} / {}: the suite says {}, the checker {violations:?}",
                    test["description"], valid
                ));
            }
        }
    }
    judged
}

/// Verifies: REQ-DOCUMENT-3. Technique: partition. Oracle: reference.
#[test]
fn every_test_of_the_suite_whose_schema_is_read_ends_in_the_suite_s_verdict() {
    let mut reach = Vec::new();
    let mut wrong = Vec::new();
    let mut refused = Vec::new();
    for (name, _, _) in FILES {
        let judged = judged(name);
        reach.push((name, judged.held, judged.refused.len()));
        wrong.extend(
            judged
                .wrong
                .into_iter()
                .map(|said| format!("{name}: {said}")),
        );
        refused.extend(
            judged
                .refused
                .into_iter()
                .map(|said| format!("{name}: {said}")),
        );
    }
    assert_eq!(wrong, Vec::<String>::new(), "verdicts not the suite's");
    assert_eq!(
        reach,
        FILES.to_vec(),
        "the tests held and the cases refused, file by file; the refused:\n{}",
        refused.join("\n")
    );
}

/// Verifies: REQ-DOCUMENT-3. Technique: partition. Oracle: specification.
#[test]
fn every_file_of_the_suite_kept_is_pinned_and_taken() {
    let sums = std::fs::read_to_string(format!("{SUITE}/SHA256SUMS")).expect("the sums");
    let mut named: Vec<&str> = sums
        .lines()
        .filter_map(|line| line.split_once("  ").map(|(_, name)| name))
        .collect();
    named.sort_unstable();
    let mut kept: Vec<String> = std::fs::read_dir(SUITE)
        .expect("the suite")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .into_string()
                .expect("UTF-8")
        })
        .filter(|name| name != "SHA256SUMS")
        .collect();
    kept.sort_unstable();
    assert_eq!(kept, named);
    pinned("LICENSE");
    // Every file but the licence is a file of cases the test takes.
    let mut taken: Vec<&str> = FILES.iter().map(|(name, _, _)| *name).collect();
    taken.push("LICENSE");
    taken.sort_unstable();
    assert_eq!(named, taken);
}
