// SPDX-License-Identifier: Apache-2.0

//! The driver's tasks beside its runs, each handed its arguments and
//! saying what it did or why it could not: a run's control groups ended,
//! the profiles set apart, the records read off the machines' shares, and
//! the manual's tasks handed to their own program.

use crate::{Fixture, TOOLS};

#[test]
fn the_control_groups_of_a_run_are_the_driver_s_task() {
    // A test's groups in a run's tree, ended: its processes killed, the
    // groups empty. The tree is a stand-in's, the kernel's own unreached.
    let fixture = Fixture::new(TOOLS);
    let scope = fixture.directory.path().join("atomos-acceptance-7-1.scope");
    for group in ["tests/a_test", "builds/a_test"] {
        std::fs::create_dir_all(scope.join(group)).expect("made");
        std::fs::write(scope.join(group).join("cgroup.events"), "populated 0\n").expect("written");
    }
    let place = scope.display().to_string();
    let said = fixture.xtask(&["control-groups", "end", &place, "a_test"], &[]);
    assert_eq!((said.code, said.output.as_str()), (Some(0), ""), "{said:?}");
    let killed = std::fs::read_to_string(scope.join("tests/a_test/cgroup.kill")).expect("written");
    assert_eq!(killed, "1");
    let said = fixture.xtask(&["control-groups", "end", &place, "another_test"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains("could not be written"), "{said:?}");
    let said = fixture.xtask(&["control-groups", "lay"], &[]);
    assert_eq!(said.code, Some(3), "{said:?}");
    assert!(
        said.errors.contains("control-groups takes lay <shell>"),
        "{said:?}"
    );
}

#[test]
fn the_conservation_task_says_what_it_set_apart_or_why_it_could_not() {
    let fixture = Fixture::new(TOOLS);
    // A run with no program and no profile: nothing to evaluate, and no
    // tool started.
    let run = fixture.directory.path().join("measured");
    std::fs::create_dir_all(run.join("debug")).expect("made");
    let out = fixture.directory.path().join("lcov.info.apart");
    let (run, out) = (run.display().to_string(), out.display().to_string());
    let said = fixture.xtask(&["conservation", &run, &out, "/nonexistent/tools"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(
        said.output,
        "0 profile(s) evaluated alone: 0 of a process that ended inside a call, a region below zero, set apart\n"
    );
    assert_eq!(std::fs::read_to_string(&out).expect("written"), "");
    let missing = format!("{run}-none");
    let said = fixture.xtask(&["conservation", &missing, &out, "/nonexistent/tools"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors.contains("could not be read, made or moved"),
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
    for task in ["oracles", "wayland", "pdf-lab", "intrusion-rules"] {
        let said = fixture.xtask(&[task], &[("CARGO", "/nonexistent/cargo")]);
        assert_eq!(said.code, Some(1), "{task}: {said:?}");
        assert!(
            said.errors.contains("/nonexistent/cargo"),
            "{task}: {said:?}"
        );
    }
}
