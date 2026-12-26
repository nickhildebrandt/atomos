// SPDX-License-Identifier: Apache-2.0

//! The CI's one deadline rule asked as a task end to end (`cargo xtask
//! deadlines`): the shell script's test steps' deadlines, the test
//! runner's programs' in one batch, and the stage histories replayed
//! against the jobs' deadlines.

use atomos_testkit::timeout::Timeout;

use crate::common::Said;
use crate::{Fixture, TOOLS};

/// The CI's driver, started by hand where a test hands it a directory for
/// its standard input.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-xtask");

// Requirement: decision 0144's point 4 held by one rule (decision 0200):
// the shell script's test steps and acceptance tests ask the driver for
// their deadlines, a line a name, as `deadlines_of` printed them.
// Technique: partition (measured, never measured, a misused command line,
// a history and names that cannot be read). Oracle: the decision's text
// and the script's form of the answer.
#[test]
fn the_script_s_deadlines_are_drawn_by_the_driver_s_one_rule() {
    let fixture = Fixture::new(TOOLS);
    let history = fixture.directory.path().join("steps.tsv");
    std::fs::write(
        &history,
        b"1\tfeature\tc1\t200.0\tok\tt\n2\tfeature\tc2\t900.0\tfailed\tt\n\
          3\tfeature\tc3\t100.0\tok\t\xff\n4\tfeature\tc4\t400.0\tok\t\xfe\n",
    )
    .expect("written");
    let path = history.display().to_string();
    let answered = |arguments: &[&str], names: &[u8]| {
        fixture
            .command(&[&["deadlines"], arguments].concat())
            .current_dir(fixture.root())
            .stdin(names)
            .output()
            .expect("ran")
    };
    let asked = |arguments: &[&str], names: &[u8]| Said::from(answered(arguments, names));
    let said = asked(
        &[&path, "feature", "300", "1800", "ok hung"],
        b"t\nnever measured\n",
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(said.output, "600\tt\n1800\tnever measured\n");
    for misused in [
        &[path.as_str(), "feature", "300"][..],
        &[path.as_str(), "feature", "five minutes", "1800", "ok"][..],
    ] {
        let said = asked(misused, b"t\n");
        assert_eq!(said.code, Some(3), "{misused:?}: {said:?}");
        assert!(said.output.is_empty(), "{said:?}");
    }
    let directory = fixture.directory.path().display().to_string();
    let said = asked(&[&directory, "feature", "300", "1800", "ok"], b"t\n");
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains("could not be read"), "{said:?}");
    // A name that is no UTF-8 is matched and answered by its bytes, as
    // awk matched and printed it: two such names stay two, each drawn
    // from its own runs and said as it was asked.
    let raw = answered(
        &[&path, "feature", "300", "1800", "ok"],
        b"\xff\n\xfe\n\xfd\n",
    );
    assert_eq!(raw.status.code(), Some(0), "{raw:?}");
    assert_eq!(raw.stdout, b"300\t\xff\n1200\t\xfe\n1800\t\xfd\n");
    // Names that cannot be read: a directory for standard input.
    let unread = atomos_testkit::run::command(PROGRAM)
        .args(["deadlines", &path, "feature", "300", "1800", "ok"])
        .current_dir(fixture.root())
        .stdin(std::fs::File::open(fixture.directory.path()).expect("opened"))
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("started");
    assert!(
        atomos_testkit::run::ended(&unread, Timeout::Answer).expect("waited"),
        "it never ended"
    );
    let said = Said::from(unread.wait_with_output().expect("reaped"));
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors.contains("the names could not be read"),
        "{said:?}"
    );
}

// Requirement: decision 0144 point 4 as amended 2026-12-26: the test
// runner asks the driver for its programs' deadlines in one batch, by the
// tree's history and every other history kept, and keeps no rule of its
// own. Technique: partition (answered; a misused command line; a history
// that cannot be read, said and counted as none; programs asked
// otherwise; programs that cannot be read). Oracle: the decision's text and the task's form of the answer.
#[test]
fn the_runner_s_program_deadlines_are_drawn_by_the_driver_s_one_rule() {
    let fixture = Fixture::new(TOOLS);
    let tree = fixture.directory.path().join("tree.tsv");
    let machine = fixture.directory.path().join("machine.tsv");
    std::fs::write(&tree, b"1\tfeature\tc1\t200.0\tok\t1.00\tmeasured\n").expect("written");
    std::fs::write(&machine, b"2\tcommit\tc2\t700.0\tok\t1.00\tlong\n").expect("written");
    let (tree, machine) = (tree.display().to_string(), machine.display().to_string());
    let asked = |arguments: &[&str], programs: &[u8]| {
        Said::from(
            fixture
                .command(&[&["deadlines", "--programs"], arguments].concat())
                .current_dir(fixture.root())
                .stdin(programs)
                .output()
                .expect("ran"),
        )
    };
    let said = asked(
        &["feature", "300", "1800", &tree, &machine],
        b"14918\tmeasured\n14918\tlong\n14918\tnever\n",
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(
        said.output,
        "600\tthree times what its one run here took\tmeasured\n\
         2100\tnever measured here; three times what its one run kept elsewhere took\tlong\n\
         1800\tnever measured here\tnever\n"
    );
    for misused in [
        &["feature", "300"][..],
        &["feature", "five minutes", "1800", tree.as_str()][..],
        &["feature", "300", "1800"][..],
    ] {
        let said = asked(misused, b"60\tkey\n");
        assert_eq!(said.code, Some(3), "{misused:?}: {said:?}");
        assert!(said.output.is_empty(), "{said:?}");
    }
    let directory = fixture.directory.path().display().to_string();
    // A history that cannot be read is said and counts as none: the
    // machine's here, so the long program is never measured.
    let said = asked(
        &["feature", "300", "1800", &tree, &directory],
        b"14918\tmeasured\n14918\tlong\n",
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(
        said.output,
        "600\tthree times what its one run here took\tmeasured\n\
         1800\tnever measured here\tlong\n"
    );
    assert!(
        said.errors.contains("could not be read") && said.errors.contains("; it counts as none"),
        "{said:?}"
    );
    let said = asked(&["feature", "300", "1800", &tree], b"sixty\tkey\n");
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors.contains("line 1 of the programs asked is not"),
        "{said:?}"
    );
    // Programs that cannot be read: a directory for standard input.
    let unread = atomos_testkit::run::command(PROGRAM)
        .args(["deadlines", "--programs", "feature", "300", "1800", &tree])
        .current_dir(fixture.root())
        .stdin(std::fs::File::open(fixture.directory.path()).expect("opened"))
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("started");
    assert!(
        atomos_testkit::run::ended(&unread, Timeout::Answer).expect("waited"),
        "it never ended"
    );
    let said = Said::from(unread.wait_with_output().expect("reaped"));
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors.contains("the programs asked could not be read"),
        "{said:?}"
    );
}

// Requirement: measurement 0194's replay a command (roadmap): a
// machine's stage history replayed against the deadlines the driver holds
// its jobs to, failing where one would have ended a run that passed.
// Technique: partition (bounds that hold, a passing run they would have
// ended, no history named, one that cannot be read). Oracle: the rule
// worked by hand, and the exit codes the task documents.
#[test]
fn a_stage_history_is_replayed_against_the_jobs_deadlines() {
    let fixture = Fixture::new(TOOLS);
    let healthy = fixture.directory.path().join("healthy.tsv");
    let slowed = fixture.directory.path().join("slowed.tsv");
    let fast = "1\tcommit\tc1\t10.0\tok\tlint\n".repeat(5);
    std::fs::write(&healthy, &fast).expect("written");
    std::fs::write(&slowed, format!("{fast}2\tcommit\tc2\t400.0\tok\tlint\n")).expect("written");
    let (healthy, slowed) = (healthy.display().to_string(), slowed.display().to_string());
    let said = fixture.xtask(&["deadlines", "--replay", &healthy], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(
        said.output,
        format!(
            "{healthy}\n5 stage runs replayed, 0 past their deadline, 0 of them passed\n\
             room\tlint\t30.00\n"
        )
    );
    let said = fixture.xtask(&["deadlines", "--replay", &healthy, &slowed], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.output
            .contains("ended\tcommit\tlint\t400.0 s\t300 s\tok\n"),
        "{said:?}"
    );
    assert!(
        said.errors
            .contains("would have ended 1 run(s) that passed"),
        "{said:?}"
    );
    let said = fixture.xtask(&["deadlines", "--replay"], &[]);
    assert_eq!(said.code, Some(3), "{said:?}");
    let directory = fixture.directory.path().display().to_string();
    let said = fixture.xtask(&["deadlines", "--replay", &directory], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains("could not be read"), "{said:?}");
}
