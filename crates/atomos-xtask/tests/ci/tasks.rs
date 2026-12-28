// SPDX-License-Identifier: Apache-2.0

//! The driver's tasks beside its runs, each handed its arguments and
//! saying what it did or why it could not: a run's control groups ended,
//! the profiles settled, the records read off the machines' shares, the
//! repository's merge drivers set up, and the manual's tasks handed to
//! their own program.

use atomos_testkit::run::Run;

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
    for task in ["oracles", "wayland", "pdf-lab", "rust"] {
        let said = fixture.xtask(&[task], &[("CARGO", "/nonexistent/cargo")]);
        assert_eq!(said.code, Some(1), "{task}: {said:?}");
        assert!(
            said.errors.contains("/nonexistent/cargo"),
            "{task}: {said:?}"
        );
    }
}

/// Verifies: the setup writes the repository's merge drivers, which no
/// clone carries over, and its check says each one lacking or defined
/// otherwise (decision 0252, amended 2026-12-28). Technique: scenario --
/// a clone without them, set up, then one driver defined as another
/// command. Oracle: specification.
#[test]
fn the_setup_writes_the_repository_s_merge_drivers_and_its_check_says_each() {
    // A clone has its tools and lacks the repository's merge drivers,
    // which no clone carries over: the check says each and fails, the
    // setup writes them, and the check holds after it.
    let ready = Fixture::new(TOOLS);
    let said = ready.xtask(&["setup", "--check"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    for lacking in [
        "merge.atomos-rows.driver is not defined",
        "merge.atomos-locks.driver is not defined",
        "merge.atomos-numbers.driver is not defined",
        "merge.atomos-derived.driver is not defined",
        "this machine has everything of ci/tools.tsv a setup can give",
    ] {
        assert!(said.all().contains(lacking), "{lacking}: {said:?}");
    }
    let said = ready.xtask(&["setup"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.all()
            .contains("the fold's merge drivers written into this repository's configuration"),
        "{said:?}"
    );
    let said = ready.xtask(&["setup", "--check"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.all()
            .contains("this repository's configuration defines the fold's merge drivers"),
        "{said:?}"
    );
    // A driver defined as another command is no driver of the fold's.
    let configured = Run::new("git")
        .args(["config", "--local", "merge.atomos-rows.driver", "cat %A"])
        .current_dir(ready.root())
        .output()
        .expect("git ran");
    assert!(configured.status.success(), "{configured:?}");
    let said = ready.xtask(&["setup", "--check"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all().contains(
            "merge.atomos-rows.driver is `cat %A`, not the fold's `timeout --kill-after=30 600 \
             cargo --locked xtask fold rows --driver %O %A %B %P`"
        ),
        "{said:?}"
    );
}
