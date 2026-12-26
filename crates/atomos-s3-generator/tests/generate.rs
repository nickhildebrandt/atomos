// SPDX-License-Identifier: Apache-2.0

//! The generator held to its golden files: the code of a small model of
//! every construct it reads (`tests/fixtures/model/`, pinned by [`PINS`]),
//! byte for byte what `tests/golden/` holds -- written again with
//! `ATOMOS_BLESS=1` -- and the same on every run; and its pins held to the
//! files they name.

use std::path::{Path, PathBuf};

use atomos_s3_generator::pins::{self, Error as Refused};
use atomos_s3_generator::{Error, Files, regenerated};

/// The fixture's files: a crate's root whose `model/` holds the model and
/// the table of codes [`PINS`] pins.
const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

/// The fixture model's pins, written by hand, and written for each test
/// into a model's directory of its own beside the fixture's files: a YAML
/// file of the tree is read by atomos-yaml's differential, which reaches
/// no other crate's tests (§5d rules 7 and 32).
const PINS: &str = "model:
  file: s3.json
  url: https://example.test/s3.json
  sha256: 18656fe4718a2da99143ab3a032d6ccfcbde28b83d9a5f7d6075998a131aac3a
codes:
  - file: codes.json
    url: https://example.test/codes.json
    sha256: 54de57535096dbb4d69c13df3ca978bfdbf358d4fc8e5723668ba4949c58c319
served:
  - operation: GetObject
    class: needed
  - operation: PutObject
    class: needed
  - operation: ListBuckets
    class: probed
refused:
  - members: [ServerSideEncryption]
    why: the fixture's refusal
amended:
  - code: MissingAuthenticationToken
    description: The request was not signed.
    why: the fixture's stray character, as AWS's table has it
";

/// Where the golden files are, each by the last part of its path.
const GOLDEN: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/golden");

/// The fixture's code, generated.
fn generated(root: &Path) -> Files {
    regenerated(root).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Each generated file's golden file.
fn golden(path: &str) -> PathBuf {
    Path::new(GOLDEN).join(Path::new(path).file_name().expect("a file's name"))
}

/// The oracle is the golden files, read by a person when they were
/// blessed: a served operation's rule, a refused one's, none for a path of its own,
/// a tag and a pattern, the codes, and the enumerations an operation
/// reaches and no other. Generating twice gives the same bytes.
#[test]
fn the_code_of_the_fixture_model_is_its_golden_files_on_every_run() {
    let fixture = fixture();
    let files = generated(fixture.path());
    assert_eq!(generated(fixture.path()), files);
    let paths: Vec<&str> = files.keys().map(String::as_str).collect();
    assert_eq!(
        paths,
        [
            "src/operation/bindings.rs",
            "src/operation/catalogue.rs",
            "src/operation/codes.rs",
            "src/operation/enumerations.rs"
        ]
    );
    let blessing = std::env::var_os("ATOMOS_BLESS").is_some_and(|bless| bless == "1");
    for (path, text) in &files {
        if blessing {
            std::fs::create_dir_all(GOLDEN).expect("the golden files' directory made");
            std::fs::write(golden(path), text).expect("blessed");
        }
        let expected = std::fs::read_to_string(golden(path))
            .unwrap_or_else(|_| panic!("{path} has no golden file: write it with ATOMOS_BLESS=1"));
        assert_eq!(
            text, &expected,
            "{path}: write it with ATOMOS_BLESS=1 and read it"
        );
    }
    let held = std::fs::read_dir(GOLDEN)
        .expect("the golden files listed")
        .count();
    assert_eq!(
        held,
        files.len(),
        "tests/golden holds a file the generator does not write"
    );
}

/// The fixture in a crate's root of the test's own: its files copied
/// into `model/`, and [`PINS`] beside them.
fn fixture() -> tempfile::TempDir {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let model = directory.path().join(pins::MODEL);
    std::fs::create_dir_all(&model).expect("made");
    for file in ["s3.json", "codes.json"] {
        atomos_testkit::mode::copied(
            Path::new(FIXTURE).join(pins::MODEL).join(file),
            model.join(file),
        )
        .expect("copied");
    }
    std::fs::write(model.join("pins.yaml"), PINS).expect("written");
    directory
}

/// The fixture of the test's own, `change` made to its files.
fn changed(change: impl FnOnce(&Path)) -> (tempfile::TempDir, Result<Files, Error>) {
    let directory = fixture();
    change(&directory.path().join(pins::MODEL));
    let result = regenerated(directory.path());
    (directory, result)
}

/// Partition: a file changed after its pin, missing, no model, no table,
/// and no pins at all -- each refused before anything is generated.
#[test]
fn a_file_that_is_not_the_one_pinned_or_not_read_is_refused() {
    let (_directory, changed_model) = changed(|model| {
        let path = model.join("s3.json");
        let mut text = std::fs::read_to_string(&path).expect("read");
        text.push('\n');
        std::fs::write(path, text).expect("written");
    });
    match changed_model {
        Err(Error::Pins(Refused::Changed { pinned, found, .. })) => assert_ne!(pinned, found),
        other => panic!("{other:?}"),
    }
    let (_directory, missing) = changed(|model| {
        std::fs::remove_file(model.join("codes.json")).expect("removed");
    });
    assert!(
        matches!(missing, Err(Error::Pins(Refused::Unread { .. }))),
        "{missing:?}"
    );
    let (_directory, unpinned) = changed(|model| {
        std::fs::remove_file(model.join("pins.yaml")).expect("removed");
    });
    assert!(
        matches!(unpinned, Err(Error::Pins(Refused::Unread { .. }))),
        "{unpinned:?}"
    );
    let (_directory, unread) = changed(|model| {
        std::fs::write(model.join("pins.yaml"), "model: 1\n").expect("written");
    });
    assert!(
        matches!(unread, Err(Error::Pins(Refused::Malformed(_)))),
        "{unread:?}"
    );
    for (file, bytes) in [("s3.json", "[]"), ("codes.json", "[]")] {
        let (_directory, malformed) = changed(|model| {
            std::fs::write(model.join(file), bytes).expect("written");
            let pins = std::fs::read_to_string(model.join("pins.yaml")).expect("read");
            let sha = hex::encode(atomos_cryptography::digest::sha256(bytes.as_bytes()));
            let original = hex::encode(atomos_cryptography::digest::sha256(
                &std::fs::read(Path::new(FIXTURE).join(pins::MODEL).join(file)).expect("read"),
            ));
            std::fs::write(model.join("pins.yaml"), pins.replace(&original, &sha))
                .expect("written");
        });
        let said = atomos_error::said(&malformed.expect_err("refused"));
        let expected = if file == "s3.json" {
            "is not read as a model: the model is no Smithy model in JSON"
        } else {
            "is not read as a table of error codes: the error codes are no table of AWS's"
        };
        assert!(said.contains(expected), "{said}");
    }
}
