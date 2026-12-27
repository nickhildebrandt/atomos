// SPDX-License-Identifier: Apache-2.0

//! The differential against the former parser: every YAML file of the
//! repository read by atomos-yaml as serde-saphyr 1.3.0 read it, the
//! readings frozen in `tests/fixtures/corpus/readings.json` by the script
//! beside it, since serde-saphyr is no dependency of the workspace any more
//! (decision 0126). A file's readings are kept by its content: a file that
//! changes gets a reading of its new content appended beside the old ones,
//! and no reading is ever rewritten.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use atomos_error::said;
use atomos_json::Value;
use serde::Deserialize;

/// The frozen readings' text.
const READINGS: &str = include_str!("fixtures/corpus/readings.json");

/// Their path from the repository's root, as a finding names it.
const READINGS_PATH: &str = "crates/atomos-yaml/tests/fixtures/corpus/readings.json";

/// The frozen readings.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Frozen {
    /// The parser that read them.
    former: String,
    /// The files atomos-yaml reads otherwise on purpose, each with the
    /// refusal it gives instead, as `Kind`'s `Debug` says it.
    by_design: BTreeMap<String, ByDesign>,
    /// Every file, by its path from the repository's root: a reading of
    /// each content it was frozen with, the oldest first.
    files: BTreeMap<String, Vec<Former>>,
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
/// from this crate's directory -- a directory or a single file -- so that a
/// change to one runs this test (M0.27). The one list of them: the script
/// beside the readings (`make-fixtures.sh`) freezes every tracked YAML file
/// outside `fuzz/`, and the lint stage's repository rule §5d.32
/// (`atomos-conformance`) reads this list and holds each such file beneath
/// a place of it, so a refreeze gives files this test reads alone, with no
/// edit by hand (M0.183). Each is written `"../../<path>"`, as the rule
/// holds it, and is the narrowest directory or file that holds its YAML,
/// so that a page, a template or a source beside it runs no differential.
const PLACES: [&str; 18] = [
    "../../crates/atomos-base-line/data/components",
    "../../crates/atomos-base-line/data/finished",
    "../../crates/atomos-base-line/data/list.yaml",
    "../../crates/atomos-base-line/data/recipes",
    "../../crates/atomos-base-line/data/toolchain.yaml",
    "../../crates/atomos-cli/data",
    "../../crates/atomos-s3/model/pins.yaml",
    "../../crates/atomos-testkit/data",
    "../../crates/atomos-wayland-protocols/protocols/pins.yaml",
    "../../docs/listings",
    "../../docs/project",
    "../../docs/schema",
    "../../examples",
    "../../manual/listings",
    "../../manual/pictures.yaml",
    "../../manual/styles",
    "../../manual/terminology.yaml",
    "../../site/site.yaml",
];

/// The place `path`, from the repository's root, lies beneath or is, and
/// the rest of it beyond the place, empty or starting with a slash; none
/// where it lies beneath no place. A place is taken from the root by its
/// two climbs, one by one: a literal of both would name the root itself,
/// which ci/affected.py refuses (M0.27).
fn place_of(path: &str) -> Option<(&'static str, &str)> {
    PLACES.iter().find_map(|place| {
        let named = place.strip_prefix("../")?.strip_prefix("../")?;
        let rest = path.strip_prefix(named)?;
        (rest.is_empty() || rest.starts_with('/')).then_some((*place, rest))
    })
}

/// The repository's file at `path`, from the root, reached through the
/// place it lies beneath.
fn file(path: &str) -> PathBuf {
    let (place, rest) =
        place_of(path).unwrap_or_else(|| panic!("{path} lies beneath no place this test names"));
    Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("{place}{rest}"))
}

/// The content of the repository's file at `path`, and its SHA-256 in
/// hexadecimal; none where the file is gone.
fn content(path: &str) -> Option<(String, String)> {
    let text = std::fs::read_to_string(file(path)).ok()?;
    let digest = hex::encode(atomos_cryptography::digest::content(text.as_bytes()));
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
    /// Changed or gone since the readings were frozen: not compared. A
    /// file gone is a finding of its own too ([`gone`]).
    changed: Vec<String>,
    /// Read otherwise than the fixture says: the failures.
    differ: Vec<String>,
}

#[test]
fn every_repository_file_reads_as_the_former_parser_read_it() {
    let frozen: Frozen = atomos_json::from_str(READINGS)
        .unwrap_or_else(|error| panic!("the frozen readings: {}", said(&error)));
    assert_eq!(frozen.former, "serde-saphyr 1.3.0");
    let mut tally = Tally::default();
    for (path, readings) in &frozen.files {
        let Some((text, digest, reading)) = content(path).and_then(|(text, digest)| {
            let reading = readings.iter().find(|reading| reading.sha256 == digest)?;
            Some((text, digest, reading))
        }) else {
            tally.changed.push(path.clone());
            continue;
        };
        let read = atomos_yaml::read::<Value>(&text);
        if let Some(design) = frozen
            .by_design
            .get(path)
            .filter(|design| design.sha256 == digest)
        {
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
    // least nine in ten of the frozen files have a reading of their present
    // content. Past that, make-fixtures.sh appends a reading of each changed
    // file's new content -- of the files it is named, or of every tracked
    // YAML file outside fuzz/, which rule §5d.32 holds beneath PLACES.
    let compared = frozen.files.len() - tally.changed.len();
    assert!(
        compared * 10 >= frozen.files.len() * 9,
        "only {compared} of {} frozen files have a reading of their present content; changed \
         or gone: {:#?}",
        frozen.files.len(),
        tally.changed
    );
}

#[test]
fn every_file_refused_by_design_is_one_of_the_frozen_files() {
    let frozen: Frozen = atomos_json::from_str(READINGS)
        .unwrap_or_else(|error| panic!("the frozen readings: {}", said(&error)));
    for path in frozen.by_design.keys() {
        assert!(frozen.files.contains_key(path), "{path} is not frozen");
    }
    for (path, readings) in &frozen.files {
        assert!(!readings.is_empty(), "{path} has no reading");
        for (n, reading) in readings.iter().enumerate() {
            assert!(
                reading.reading.is_some() != reading.refused.is_some(),
                "{path} has a reading or a refusal, not both or neither"
            );
            assert_eq!(reading.sha256.len(), 64, "{path}");
            assert!(
                readings[..n]
                    .iter()
                    .all(|earlier| earlier.sha256 != reading.sha256),
                "{path} has two readings of one content"
            );
        }
    }
}

/// Every file the readings in `text` name -- frozen, or refused by design
/// -- that `held` says the tree no longer holds: a finding at each line of
/// `text` that names it, in the order of the paths.
fn gone(text: &str, frozen: &Frozen, held: impl Fn(&str) -> bool) -> Vec<String> {
    let missing: BTreeSet<&str> = frozen
        .files
        .keys()
        .chain(frozen.by_design.keys())
        .map(String::as_str)
        .filter(|path| !held(path))
        .collect();
    missing
        .into_iter()
        .flat_map(|path| {
            let named = format!("\"{path}\":");
            text.lines()
                .zip(1..)
                .filter(move |(line, _)| line.contains(&named))
                .map(move |(_, number)| {
                    format!(
                        "{READINGS_PATH}:{number}: {path} is frozen, but the tree holds no such \
                         file: freeze the readings anew with make-fixtures.sh beside them in the \
                         commit that removes or renames it, a file refused by design taken out of \
                         \"by_design\" or named anew there by hand first"
                    )
                })
        })
        .collect()
}

/// Whether the tree holds the repository's file at `path`.
fn held(path: &str) -> bool {
    file(path).is_file()
}

/// Verifies: REQ-CI-6201. Technique: exhaustive. Oracle: specification.
#[test]
fn every_file_the_readings_name_is_in_the_tree() {
    let frozen: Frozen = atomos_json::from_str(READINGS)
        .unwrap_or_else(|error| panic!("the frozen readings: {}", said(&error)));
    assert_eq!(gone(READINGS, &frozen, held), Vec::<String>::new());
}

/// Verifies: REQ-CI-6201. Technique: partition. Oracle: specification.
#[test]
fn a_file_taken_from_the_tree_is_found_at_each_line_that_names_it() {
    let frozen: Frozen = atomos_json::from_str(READINGS)
        .unwrap_or_else(|error| panic!("the frozen readings: {}", said(&error)));
    // The line a finding names, read back from the readings.
    let begins = |finding: &str| {
        finding
            .strip_prefix(&format!("{READINGS_PATH}:"))
            .and_then(|rest| rest.split(':').next())
            .and_then(|number| number.parse::<usize>().ok())
            .and_then(|number| READINGS.lines().nth(number.checked_sub(1)?))
            .unwrap_or_else(|| panic!("no line of the readings in {finding}"))
    };
    // A recipe frozen alone, and one refused by design as well.
    let recipes = "crates/atomos-base-line/data/recipes/";
    let alone = frozen
        .files
        .keys()
        .find(|path| path.starts_with(recipes) && !frozen.by_design.contains_key(*path))
        .expect("a recipe frozen alone");
    let designed = frozen
        .by_design
        .keys()
        .find(|path| path.starts_with(recipes))
        .expect("a recipe refused by design");
    assert!(held(alone) && held(designed));

    let found = gone(READINGS, &frozen, |path| path != alone && held(path));
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(begins(&found[0]).starts_with(&format!("\"{alone}\": [")));
    assert!(found[0].contains(&format!(
        ": {alone} is frozen, but the tree holds no such file"
    )));

    // Named twice: among those refused by design, and among the files.
    let found = gone(READINGS, &frozen, |path| path != designed && held(path));
    assert_eq!(found.len(), 2, "{found:#?}");
    assert!(begins(&found[0]).starts_with("\"by_design\": {"));
    assert!(begins(&found[1]).starts_with(&format!("\"{designed}\": [")));
}

/// Verifies: REQ-CI-31. Technique: exhaustive. Oracle: specification.
#[test]
fn the_frozen_files_and_the_places_cover_each_other() {
    let frozen: Frozen = atomos_json::from_str(READINGS)
        .unwrap_or_else(|error| panic!("the frozen readings: {}", said(&error)));
    let mut held = BTreeMap::<&str, usize>::new();
    for path in frozen.files.keys() {
        let (place, _) = place_of(path)
            .unwrap_or_else(|| panic!("{path} lies beneath no place this test names"));
        *held.entry(place).or_default() += 1;
    }
    let places: Vec<&str> = held.keys().copied().collect();
    let mut named = PLACES.to_vec();
    named.sort_unstable();
    assert_eq!(places, named, "each place holds a frozen file: {held:#?}");
}
