// SPDX-License-Identifier: Apache-2.0

//! The driver's tasks beside its runs, each handed its arguments and
//! saying what it did or why it could not: a run's control groups ended,
//! the profiles settled, the records read off the machines' shares, and
//! the manual's tasks handed to their own program.

use crate::{Fixture, TOOLS};

#[test]
fn the_control_groups_of_a_run_are_the_driver_s_task() {
    // A test's groups are ended by the acceptance runner itself
    // (atomos_ci::admission, its tests); the command line lays the tree and
    // bears a test into it, and says so where it is asked anything else.
    let fixture = Fixture::new(TOOLS);
    let said = fixture.xtask(&["control-groups", "lay"], &[]);
    assert_eq!(said.code, Some(3), "{said:?}");
    assert!(
        said.errors.contains("control-groups takes lay <shell>"),
        "{said:?}"
    );
}

#[test]
fn the_conservation_task_says_what_it_settled_or_why_it_could_not() {
    let fixture = Fixture::new(TOOLS);
    // A run with no program and no profile: nothing to settle.
    let run = fixture.directory.path().join("measured");
    std::fs::create_dir_all(run.join("debug")).expect("made");
    let run = run.display().to_string();
    let said = fixture.xtask(&["conservation", &run], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(
        said.output,
        "0 profile(s) settled against the mappings of 0 program(s): 0 function count(s) read, 0 of them \
         set aside in 0 process(es), each with a region its own counters put below zero -- a function the \
         process never left (settled.tsv); 0 unmapped and 0 of too few counters, which llvm-cov passes over too\n"
    );
    let missing = format!("{run}-none");
    let said = fixture.xtask(&["conservation", &missing], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors
            .contains("could not be read, written, made or moved"),
        "{said:?}"
    );
}

#[test]
fn the_shares_task_says_how_many_records_it_read_or_why_it_could_not() {
    let fixture = Fixture::new(TOOLS);
    // No share: no record, and debugfs never started.
    let shares = fixture.directory.path().join("shares");
    let run = fixture.directory.path().join("measured");
    std::fs::create_dir_all(&shares).expect("made");
    let (listed, run) = (shares.display().to_string(), run.display().to_string());
    let said = fixture.xtask(&["shares", &listed, &run], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(said.output, "0 record(s) read off the machines' shares\n");
    // Shares that are a file, not a directory.
    let file = fixture.directory.path().join("a-file");
    std::fs::write(&file, "").expect("written");
    let file = file.display().to_string();
    let said = fixture.xtask(&["shares", &file, &run], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors
            .contains("could not be read, written or removed"),
        "{said:?}"
    );
}

#[test]
fn the_manual_s_tasks_are_handed_to_their_own_program() {
    let fixture = Fixture::new(TOOLS);
    // Outside the workspace cargo finds no such package: its status is the
    // task's.
    let said = fixture.xtask(&["manual", "check"], &[]);
    assert_eq!(said.code, Some(101), "{said:?}");
    for task in [
        "oracles",
        "wayland",
        "pdf-lab",
        "picture-lab",
        "rust",
        "intrusion-rules",
    ] {
        let said = fixture.xtask(&[task], &[("CARGO", "/nonexistent/cargo")]);
        assert_eq!(said.code, Some(1), "{task}: {said:?}");
        assert!(
            said.errors.contains("/nonexistent/cargo"),
            "{task}: {said:?}"
        );
    }
}
