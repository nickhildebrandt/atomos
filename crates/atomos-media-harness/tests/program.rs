// SPDX-License-Identifier: Apache-2.0

//! What `atomos-media-harness` says to its command line: to `--version` the
//! one line every atomos program says (decision 0068); to `list` its
//! claims; to a command line that does not read, why, with exit code 2;
//! and to a claim asked of a laid-out machine with no corpus, its record
//! -- one JSON line of the harness's format, unmet -- with the status the
//! harness gives an unmet claim, 0.

use atomos_hardware_harness::record::{Record, Verdict};
use atomos_testkit::run::Run;

const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-media-harness");

#[test]
fn the_program_says_its_version_and_lists_its_claims() {
    let version = Run::new(PROGRAM)
        .args(["--version"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(version.status.success(), "{version:?}");
    assert_eq!(
        String::from_utf8_lossy(&version.stdout),
        format!("{}\n", atomos_version::Identity::of("atomos-media-harness"))
    );
    let list = Run::new(PROGRAM)
        .args(["list"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(list.status.success(), "{list:?}");
    assert_eq!(
        String::from_utf8_lossy(&list.stdout),
        "encoding\nhdr\nencode-fluidity\n"
    );
}

#[test]
fn a_command_line_that_does_not_read_ends_with_two_and_says_why() {
    let out = Run::new(PROGRAM)
        .args(["transcode"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "atomos-media-harness: no claim is called \"transcode\" (encoding, hdr or encode-fluidity)\n"
    );
}

#[test]
fn a_claim_without_a_corpus_answers_its_unmet_record_and_takes_its_scratch_away() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path().to_string_lossy().into_owned();
    let out = Run::new(PROGRAM)
        .args(["hdr", "--root", &root])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let line = String::from_utf8_lossy(&out.stdout);
    let record: Record = serde_json::from_str(line.trim_end()).expect("a record");
    assert_eq!(record.claim, "hdr");
    assert_eq!(record.verdict, Verdict::Unmet);
    assert_eq!(
        record.evidence,
        ["no clip to measure: no --corpus was given"]
    );
    let left: Vec<_> = std::fs::read_dir(directory.path().join("run/atomos-hardware-harness"))
        .expect("the harness's directory")
        .collect();
    assert_eq!(left.len(), 0, "the run's scratch is taken away");
}

#[test]
fn a_scratch_directory_that_cannot_be_made_is_an_invalid_record() {
    let directory = tempfile::tempdir().expect("a directory");
    // A file where the harness's directory goes.
    std::fs::create_dir_all(directory.path().join("run")).expect("made");
    std::fs::write(directory.path().join("run/atomos-hardware-harness"), b"").expect("written");
    let root = directory.path().to_string_lossy().into_owned();
    let out = Run::new(PROGRAM)
        .args(["encoding", "--root", &root])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(75), "{out:?}");
    let line = String::from_utf8_lossy(&out.stdout);
    let record: Record = serde_json::from_str(line.trim_end()).expect("a record");
    assert_eq!(record.verdict, Verdict::Invalid);
    assert!(
        record.evidence[0].starts_with("the scratch directory "),
        "{record:?}"
    );
}
