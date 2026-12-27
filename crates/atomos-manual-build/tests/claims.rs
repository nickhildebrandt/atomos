// SPDX-License-Identifier: Apache-2.0

//! The claims a run's machine tests judged, read back from their records
//! by the program the driver hands the job to as the effect stage asks it
//! (`cargo xtask claims counted`, roadmap M0.268), end to end over records
//! of the test's own. Technique: scenario tests over the requirement, one
//! cause each; the oracle is the job's rule.

use std::io::Write as _;
use std::path::Path;

use atomos_archive_encoder::{Encoder, Encoding};
use atomos_test_world::record::encoded;
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// The program, as cargo built it for these tests.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-manual-build");

/// What the program said: its exit code, none where a signal ended it,
/// and what it wrote to its output and to its errors.
#[derive(Debug)]
struct Said {
    code: Option<i32>,
    output: String,
    errors: String,
}

impl Said {
    /// Everything it said, both streams.
    fn all(&self) -> String {
        format!("{}{}", self.output, self.errors)
    }
}

/// The program's claims task run with `arguments`.
fn claims(arguments: &[&str]) -> Said {
    let ran = Run::new(PROGRAM)
        .args(["claims"])
        .args(arguments)
        .timeout(Timeout::Start)
        .output()
        .expect("the program ran");
    Said {
        code: ran.status.code(),
        output: String::from_utf8_lossy(&ran.stdout).into_owned(),
        errors: String::from_utf8_lossy(&ran.stderr).into_owned(),
    }
}

/// `octets` kept at `at`, gzip-compressed, as the test kit keeps a
/// record's consoles and its daemons' lines.
fn gzipped(at: &Path, octets: &[u8]) {
    let mut gzip = Encoder::new(Encoding::Gzip(6), Vec::new()).expect("an encoder");
    gzip.write_all(octets).expect("compressed");
    std::fs::write(at, gzip.finish().expect("compressed")).expect("written");
}

// Requirement: roadmap M0.268, widened 2026-12-24 (passingproof) -- the
// effect stage ends with the claims its machine tests judged, counted by
// kind, and fails a test whose record does not keep what its machines
// answered.
// Technique: four runs' records through the driver's program, each
// machine's daemon's line kept beside its console as the test kit keeps it
// -- one that passed, one whose record lost its claims (the breaker), one
// whose console was cut in the middle of an answer, and one whose tests
// kept no record at all. Oracle: the rule of the program's `claims`: the
// table last, exit 0; the test named, exit 1; the answers are the
// daemon's line's, never a console's, whose cut changes nothing; a stage
// that ran targets and kept no record fails.
#[test]
fn the_effect_stage_counts_the_claims_its_tests_judged_and_fails_a_test_that_kept_none() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let held = "TESTD ok system:hostname/live [hostname:4]\t\ttook=1\tkind=file-equals\t\
                asked=/etc/hostname\\tgw\traw=gw\tat=1798134594123";
    // A record of the run `run`: its claims, where it keeps them, its
    // machine's console, and its daemon's line beside it saying `said`, a
    // record a line.
    let record = |run: &str, claims: Option<&str>, console: &str, said: &[&str]| {
        let at = directory.path().join(run).join("qemu-gw/boots");
        for kept in ["consoles", "daemon"] {
            std::fs::create_dir_all(at.join(kept)).expect("made");
        }
        if let Some(claims) = claims {
            std::fs::write(at.join("claims"), claims).expect("written");
        }
        gzipped(&at.join("consoles/1-serial.log.gz"), console.as_bytes());
        let line: Vec<u8> = said
            .iter()
            .flat_map(|answer| encoded(answer).expect("a line a record carries"))
            .collect();
        gzipped(&at.join("daemon/1-testd.log.gz"), &line);
        directory.path().join(run).display().to_string()
    };
    let passed = record(
        "passed",
        Some(&format!("1\t{held}\n")),
        &format!("{held}\r\n"),
        &[held],
    );
    let said = claims(&["counted", &passed, "1"]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.all().ends_with(
            "note: claims judged on machines: 1 answer in 1 test record, by kind\n\
             note:   kind               ok    failed elsewhere   unbuilt   skipped  unjudged\n\
             note:   file-equals         1         0         0         0         0         0\n"
        ),
        "{said:?}"
    );
    let lost = record("lost", None, &format!("{held}\n"), &[held]);
    let said = claims(&["counted", &lost, "1"]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all().contains(
            "qemu-gw/boots: the record keeps no claims, and its speakers' lines hold 1 answer"
        ),
        "{said:?}"
    );
    let cut = record(
        "cut",
        Some(&format!("1\t{held}\n")),
        &format!("{held}\nTESTD ok system:timezone [timez"),
        &[held],
    );
    let said = claims(&["counted", &cut, "1"]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.all().ends_with(
            "note: claims judged on machines: 1 answer in 1 test record, by kind\n\
             note:   kind               ok    failed elsewhere   unbuilt   skipped  unjudged\n\
             note:   file-equals         1         0         0         0         0         0\n"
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

// Requirement: a misused command line of the program ends in two, its use
// said, as every task of the program's ends, the claims job's too.
// Technique: equivalence partitioning of a misused command line -- no
// verb, no records, no count, an empty directory's name, a count that is
// no number. Oracle: the program's grammar, as clap says a misuse: exit
// 2, and the usage or where the help is read (a value refused says no
// usage).
#[test]
fn a_misused_claims_command_line_ends_in_two_saying_its_use() {
    for arguments in [
        &[][..],
        &["counted"],
        &["counted", "records"],
        &["counted", "", "1"],
        &["counted", "records", "some"],
    ] {
        let said = claims(arguments);
        assert_eq!(said.code, Some(2), "{arguments:?}: {said:?}");
        assert!(
            said.errors.contains("Usage: ") || said.errors.contains("'--help'"),
            "{arguments:?}: {said:?}"
        );
    }
}
