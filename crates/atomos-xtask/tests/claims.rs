// SPDX-License-Identifier: Apache-2.0

//! The claims a run's machine tests judged, read back from their records
//! by the driver's program as the effect stage asks it (`cargo xtask
//! __claims counted`, `atomos_ci::claims`, roadmap M0.268), end to end over
//! records of the test's own. Technique: scenario tests over the
//! requirement, one cause each; the oracle is the job's rule.

mod common;

use std::io::Write as _;

use atomos_archive_encoder::{Encoder, Encoding};
use atomos_archive_methods::Gzip;
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

use common::Said;

/// The driver's program, as cargo built it for these tests.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-xtask");

/// The driver's claims job run with `arguments`.
fn claims(arguments: &[&str]) -> Said {
    Said::from(
        Run::new(PROGRAM)
            .args(["__claims"])
            .args(arguments)
            .timeout(Timeout::Start)
            .output()
            .expect("the driver ran"),
    )
}

// Requirement: roadmap M0.268, widened 2026-12-24 (passingproof) -- the
// effect stage ends with the claims its machine tests judged, counted by
// kind, and fails a test whose record does not keep what its machines
// answered.
// Technique: four runs' records through the driver's program -- one that
// passed, one whose record lost its claims (the breaker), one whose kept
// transcript was cut in the middle of an answer as the test ended its
// machine, and one whose tests kept no record at all. Oracle: the rule of
// `atomos_ci::claims`: the table last, exit 0; the test named, exit 1; a
// line cut short is no answer, and the whole ones before it are kept where
// the test's word says it ended the machine there; a stage that ran
// targets and kept no record fails.
#[test]
fn the_effect_stage_counts_the_claims_its_tests_judged_and_fails_a_test_that_kept_none() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let held = "TESTD ok system:hostname/live [hostname:4]\t\ttook=1\tkind=file-equals\t\
                asked=/etc/hostname\\tgw\traw=gw\tat=1798134594123";
    let summed = "TESTD summary 1 answered, 0 failed, 0 elsewhere, 0 unbuilt, 0 unjudged";
    let record = |run: &str, claims: Option<&str>, transcript: &str| {
        let at = directory.path().join(run).join("qemu-gw/boots");
        std::fs::create_dir_all(at.join("transcripts")).expect("made");
        if let Some(claims) = claims {
            std::fs::write(at.join("claims"), claims).expect("written");
        }
        let mut gzip = Encoder::new(Encoding::Gzip(Gzip(6)), Vec::new()).expect("an encoder");
        gzip.write_all(transcript.as_bytes()).expect("compressed");
        std::fs::write(
            at.join("transcripts/1-transcript.gz"),
            gzip.finish().expect("compressed"),
        )
        .expect("written");
        directory.path().join(run).display().to_string()
    };
    let passed = record(
        "passed",
        Some(&format!("1\t{held}\n")),
        &format!("{held}\n{summed}\n"),
    );
    let said = claims(&["counted", &passed, "1"]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.all().ends_with(
            "note: claims judged on machines: 1 answer in 1 test record, by kind\n\
             note:   kind               ok    failed elsewhere   unbuilt  unjudged\n\
             note:   file-equals         1         0         0         0         0\n"
        ),
        "{said:?}"
    );
    let lost = record("lost", None, &format!("{held}\n{summed}\n"));
    let said = claims(&["counted", &lost, "1"]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all().contains(
            "qemu-gw/boots: the record keeps no claims, and its transcripts hold 1 answer"
        ),
        "{said:?}"
    );
    let cut = record(
        "cut",
        Some(&format!("1\t{held}\n")),
        &format!("{held}\nTESTD ok system:timezone [timez"),
    );
    // The test's word: it ended machine 1 within the start's first round,
    // after the 2 lines the record kept, the last of them cut short.
    std::fs::write(
        std::path::Path::new(&cut).join("qemu-gw/boots/ended"),
        "1\t2\t1\n",
    )
    .expect("written");
    let said = claims(&["counted", &cut, "1"]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.all().ends_with(
            "note: claims judged on machines: 1 answer in 1 test record, by kind\n\
             note:   kind               ok    failed elsewhere   unbuilt  unjudged\n\
             note:   file-equals         1         0         0         0         0\n"
        ),
        "{said:?}"
    );
    // A stage that ran a target whose tests kept no record at all fails;
    // one that ran none passes.
    let empty = directory.path().join("empty").display().to_string();
    let said = claims(&["counted", &empty, "2"]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all().contains(&format!(
            "2 acceptance test targets ran, and no test kept a record in {empty}"
        )),
        "{said:?}"
    );
    let said = claims(&["counted", &empty, "0"]);
    assert_eq!(said.code, Some(0), "{said:?}");
}

// Requirement: the driver's misused command line ends in three, its use
// said (decision 0200), for the claims job too.
// Technique: equivalence partitioning of a misused command line -- no
// verb, no records, no count, an empty directory's name, a count that is
// no number. Oracle: the driver's rule: exit 3, the refusal said in GNU's
// words and the help pointed to.
#[test]
fn a_misused_claims_command_line_ends_in_three_saying_its_use() {
    for arguments in [
        &[][..],
        &["counted"],
        &["counted", "records"],
        &["counted", "", "1"],
        &["counted", "records", "some"],
    ] {
        let said = claims(arguments);
        assert_eq!(said.code, Some(3), "{arguments:?}: {said:?}");
        assert!(
            said.errors.starts_with("cargo xtask: ")
                && said.errors.contains("Try 'cargo xtask __claims")
                && said.errors.ends_with(" --help' for more information.\n"),
            "{said:?}"
        );
    }
}
