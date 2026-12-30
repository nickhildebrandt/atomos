// SPDX-License-Identifier: Apache-2.0

//! The differential against the former parser: the repository's YAML files
//! as they were frozen, each read by atomos-yaml as serde-saphyr 1.3.0 read
//! it. The texts and the former parser's readings are frozen together in
//! `tests/fixtures/corpus/readings.json` by the script beside it, since
//! serde-saphyr is no dependency of the workspace any more (decision 0126).
//!
//! The test reads the frozen texts, never the tree's files, so a file that
//! changes, moves or goes takes nothing from the differential, and the
//! readings need no refreeze for it. A refreeze is wanted only when a
//! construct of the language that no frozen text holds yet is to be held to
//! the former parser: then `make-fixtures.sh` freezes the tree's YAML as it
//! is, and a person judges again each file refused by design whose text
//! changed (M0.198).

use std::collections::BTreeMap;

use atomos_error::said;
use atomos_json::Value;
use serde::Deserialize;

/// The frozen readings.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Frozen {
    /// The parser that read them.
    former: String,
    /// The files atomos-yaml reads otherwise on purpose, each with the
    /// refusal it gives instead, as `Kind`'s `Debug` says it, and the
    /// SHA-256 of the text that was judged so.
    by_design: BTreeMap<String, ByDesign>,
    /// Every file, by its path from the repository's root when it was
    /// frozen.
    files: BTreeMap<String, Former>,
}

/// A file atomos-yaml refuses where the former parser read it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ByDesign {
    sha256: String,
    kind: String,
}

/// A frozen file, and what the former parser made of it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Former {
    /// The SHA-256 of its text, in hexadecimal.
    sha256: String,
    /// Its text, as it was frozen.
    text: String,
    /// The value the former parser read.
    reading: Option<Value>,
    /// Why it refused the file, where it did.
    refused: Option<String>,
}

/// The frozen readings, read.
fn frozen() -> Frozen {
    atomos_json::from_str(include_str!("fixtures/corpus/readings.json"))
        .unwrap_or_else(|error| panic!("the frozen readings: {}", said(&error)))
}

/// The SHA-256 of `text`, in hexadecimal.
fn digest(text: &str) -> String {
    atomos_hexadecimal::encode(atomos_cryptography::digest::content(text.as_bytes()))
}

/// How the frozen files fared.
#[derive(Debug, Default)]
struct Tally {
    /// Read as the former parser read them.
    same: Vec<String>,
    /// Refused by both readers.
    both_refused: Vec<String>,
    /// Refused by atomos-yaml on purpose, as the fixture says.
    by_design: Vec<String>,
    /// Read otherwise than the fixture says: the failures.
    differ: Vec<String>,
}

/// Verifies: REQ-CI-6204. Technique: exhaustive. Oracle: reference.
#[test]
fn every_frozen_text_reads_as_the_former_parser_read_it() {
    let frozen = frozen();
    assert_eq!(frozen.former, "serde-saphyr 1.3.0");
    let mut tally = Tally::default();
    for (path, former) in &frozen.files {
        let read = atomos_yaml::read::<Value>(&former.text);
        if let Some(design) = frozen.by_design.get(path) {
            let refused = read
                .as_ref()
                .err()
                .map(|error| format!("{:?}", error.kind()));
            if refused.as_deref() == Some(design.kind.as_str()) {
                tally.by_design.push(path.clone());
            } else {
                tally
                    .differ
                    .push(format!("{path}: refused by design as {}", design.kind));
            }
            continue;
        }
        match (read, &former.reading, &former.refused) {
            (Ok(value), Some(reading), None) if value == *reading => tally.same.push(path.clone()),
            (Err(_), None, Some(_)) => tally.both_refused.push(path.clone()),
            (Ok(_), Some(_), None) => tally.differ.push(format!("{path}: read otherwise")),
            (Err(error), _, _) => tally.differ.push(format!("{path}: {}", said(&error))),
            (Ok(_), _, _) => tally
                .differ
                .push(format!("{path}: the former parser refused it")),
        }
    }
    println!(
        "{} file(s) frozen: {} read the same, {} refused by both, {} refused by design",
        frozen.files.len(),
        tally.same.len(),
        tally.both_refused.len(),
        tally.by_design.len()
    );
    assert_eq!(tally.differ, Vec::<String>::new(), "read otherwise");
}

/// Verifies: REQ-CI-6204. Technique: exhaustive. Oracle: specification.
#[test]
fn every_frozen_text_is_the_one_its_digest_names_and_was_judged() {
    let frozen = frozen();
    for (path, former) in &frozen.files {
        assert_eq!(digest(&former.text), former.sha256, "{path}");
        assert!(
            former.reading.is_some() != former.refused.is_some(),
            "{path} has a reading or a refusal, not both or neither"
        );
    }
    for (path, design) in &frozen.by_design {
        let former = frozen
            .files
            .get(path)
            .unwrap_or_else(|| panic!("{path} is refused by design but not frozen"));
        assert_eq!(
            design.sha256, former.sha256,
            "{path}: judged on another text"
        );
    }
}
