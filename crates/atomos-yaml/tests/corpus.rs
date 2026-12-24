// SPDX-License-Identifier: Apache-2.0

//! The differential against the former parser: every YAML file of the
//! repository read by atomos-yaml as serde-saphyr 1.3.0 read it, the
//! readings frozen in `tests/fixtures/corpus/readings.json` by the script
//! beside it, since serde-saphyr is no dependency of the workspace any more
//! (decision 0126).

use std::collections::BTreeMap;
use std::path::Path;

use atomos_error::said;
use serde::Deserialize;
use serde_json::Value;

/// The frozen readings.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Frozen {
    /// The parser that read them.
    former: String,
    /// The files atomos-yaml reads otherwise on purpose, each with the
    /// refusal it gives instead, as `Kind`'s `Debug` says it.
    by_design: BTreeMap<String, ByDesign>,
    /// Every file, by its path from the repository's root.
    files: BTreeMap<String, Former>,
}

/// A file atomos-yaml refuses where the former parser read it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ByDesign {
    sha256: String,
    kind: String,
}

/// What the former parser made of a file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Former {
    /// The SHA-256 of the file's content, as it was read.
    sha256: String,
    /// The value it read.
    reading: Option<Value>,
    /// Why it refused the file, where it did.
    refused: Option<String>,
}

/// The places of the repository the frozen files lie beneath, each named
/// from this crate's directory, so that a change to one runs this test
/// (M0.27).
const PLACES: [&str; 7] = [
    "../../crates/atomos-cli",
    "../../crates/atomos-testkit",
    "../../crates/atomos-wayland-protocols",
    "../../docs",
    "../../examples",
    "../../manual",
    "../../site",
];

/// The content of the repository's file at `path`, and its SHA-256 in
/// hexadecimal; none where the file is gone.
fn content(path: &str) -> Option<(String, String)> {
    let (place, rest) = PLACES
        .iter()
        .find_map(|place| {
            let rest = path
                .strip_prefix(place.rsplit("../").next()?)?
                .strip_prefix('/')?;
            Some((place, rest))
        })
        .unwrap_or_else(|| panic!("{path} lies beneath no place this test names"));
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join(place).join(rest);
    let text = std::fs::read_to_string(file).ok()?;
    let digest = atomos_hexadecimal::encode(atomos_cryptography::digest::sha256(text.as_bytes()));
    Some((text, digest))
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
    /// Changed or gone since the readings were frozen: not compared.
    changed: Vec<String>,
    /// Read otherwise than the fixture says: the failures.
    differ: Vec<String>,
}

#[test]
fn every_repository_file_reads_as_the_former_parser_read_it() {
    let frozen: Frozen = serde_json::from_str(include_str!("fixtures/corpus/readings.json"))
        .unwrap_or_else(|error| panic!("the frozen readings: {}", said(&error)));
    assert_eq!(frozen.former, "serde-saphyr 1.3.0");
    let mut tally = Tally::default();
    for (path, reading) in &frozen.files {
        let Some((text, digest)) = content(path).filter(|(_, digest)| *digest == reading.sha256)
        else {
            tally.changed.push(path.clone());
            continue;
        };
        let read = atomos_yaml::read::<Value>(&text);
        if let Some(design) = frozen.by_design.get(path) {
            let refused = read
                .as_ref()
                .err()
                .map(|error| format!("{:?}", error.kind()));
            if design.sha256 == digest && refused.as_deref() == Some(design.kind.as_str()) {
                tally.by_design.push(path.clone());
            } else {
                tally
                    .differ
                    .push(format!("{path}: refused by design as {}", design.kind));
            }
            continue;
        }
        match (read, &reading.reading, &reading.refused) {
            (Ok(value), Some(former), None) if value == *former => tally.same.push(path.clone()),
            (Err(_), None, Some(_)) => tally.both_refused.push(path.clone()),
            (Ok(_), Some(_), None) => tally.differ.push(format!("{path}: read otherwise")),
            (Err(error), _, _) => tally.differ.push(format!("{path}: {}", said(&error))),
            (Ok(_), _, _) => tally
                .differ
                .push(format!("{path}: the former parser refused it")),
        }
    }
    println!(
        "{} file(s) frozen: {} read the same, {} refused by both, {} refused by design, {} changed \
         since",
        frozen.files.len(),
        tally.same.len(),
        tally.both_refused.len(),
        tally.by_design.len(),
        tally.changed.len()
    );
    assert!(
        tally.differ.is_empty(),
        "read otherwise: {:#?}",
        tally.differ
    );
    // The differential must not decay to nothing as the files change: at
    // least nine in ten of the frozen files are still as they were read.
    // Past that, the readings are frozen again by make-fixtures.sh from a
    // checkout of the commit before serde-saphyr was taken out.
    let compared = frozen.files.len() - tally.changed.len();
    assert!(
        compared * 10 >= frozen.files.len() * 9,
        "only {compared} of {} frozen files are as they were read; changed or gone: {:#?}",
        frozen.files.len(),
        tally.changed
    );
}

#[test]
fn every_file_refused_by_design_is_one_of_the_frozen_files() {
    let frozen: Frozen = serde_json::from_str(include_str!("fixtures/corpus/readings.json"))
        .unwrap_or_else(|error| panic!("the frozen readings: {}", said(&error)));
    for path in frozen.by_design.keys() {
        assert!(frozen.files.contains_key(path), "{path} is not frozen");
    }
    for (path, reading) in &frozen.files {
        assert!(
            reading.reading.is_some() != reading.refused.is_some(),
            "{path} has a reading or a refusal, not both or neither"
        );
        assert_eq!(reading.sha256.len(), 64, "{path}");
    }
}
