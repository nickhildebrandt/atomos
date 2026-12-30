// SPDX-License-Identifier: Apache-2.0

//! The driver's tasks beside its runs, each handed its arguments and
//! saying what it did or why it could not: a run's control groups ended,
//! the profiles settled, the records read off the machines' shares, a
//! runner's log kept as evidence, the manual's tasks handed to their own
//! program, and the form the rules hold written by `cargo xtask format`.

use crate::{Fixture, TOOLS};

#[test]
fn the_control_groups_of_a_run_are_the_driver_s_task() {
    // A test's groups are ended by the acceptance runner itself
    // (atomos_ci::admission, its tests); the command line lays the tree and
    // bears a test into it, and says so where it is asked anything else.
    let fixture = Fixture::new(TOOLS);
    let said = fixture.xtask(&["setup", "control-groups"], &[]);
    assert_eq!(said.code, Some(3), "{said:?}");
    assert!(
        said.errors.starts_with("cargo xtask: ")
            && said
                .errors
                .contains("Try 'cargo xtask setup control-groups --help' for more information."),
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
    let said = fixture.xtask(&["__conservation", &run], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(
        said.output,
        "0 profile(s) settled against the mappings of 0 program(s): 0 function count(s) read, 0 of them \
         set aside in 0 process(es), each with a region its own counters put below zero -- a function the \
         process never left (settled.tsv); 0 unmapped and 0 of too few counters, which llvm-cov passes over too\n"
    );
    let missing = format!("{run}-none");
    let said = fixture.xtask(&["__conservation", &missing], &[]);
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
    let said = fixture.xtask(&["__shares", &listed, &run], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(said.output, "0 record(s) read off the machines' shares\n");
    // Shares that are a file, not a directory.
    let file = fixture.directory.path().join("a-file");
    std::fs::write(&file, "").expect("written");
    let file = file.display().to_string();
    let said = fixture.xtask(&["__shares", &file, &run], &[]);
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
    let said = fixture.xtask(&["validate", "manual"], &[]);
    assert_eq!(said.code, Some(101), "{said:?}");
    for task in [
        &["build", "oracles"][..],
        &["protocol", "update"],
        &["corpus", "update"],
        &["rust-release", "verify", "--signature", "s", "m"],
        &["intrusion-rules", "update"],
    ] {
        let said = fixture.xtask(task, &[("CARGO", "/nonexistent/cargo")]);
        assert_eq!(said.code, Some(1), "{task:?}: {said:?}");
        assert!(
            said.errors.contains("/nonexistent/cargo"),
            "{task:?}: {said:?}"
        );
    }
}

#[test]
fn a_file_evidence_cannot_read_is_said_by_its_path_and_ends_in_one() {
    // Technique: error guessing (the runner's log gone before it is kept).
    // Oracle: the path in the driver's line, and status 1.
    let fixture = Fixture::new(TOOLS);
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let missing = directory.path().join("missing.log");
    let said = fixture.xtask(
        &[
            "evidence",
            "create",
            "--output",
            &directory.path().join("output.log").display().to_string(),
            &missing.display().to_string(),
        ],
        &[],
    );
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all()
            .contains(&format!("{} could not be read", missing.display())),
        "{said:?}"
    );
}

/// Verifies: REQ-CI-28. Technique: state-transition, fault-injection. Oracle:
/// specification.
/// §5d rules 24 and 25: `cargo xtask format` puts the Rust of the files the
/// change touches, or of the paths named, in order, rustfmt over it; what
/// it cannot mend, a rustfmt that refuses or is not there, and a file it
/// cannot read each end in one (§10's exit codes).
#[test]
fn the_format_puts_the_order_right_runs_rustfmt_and_says_what_it_could_not() {
    let fixture = Fixture::new(TOOLS);
    let path = fixture.conformant();
    let main = "crates/atomos-xtask/src/main.rs";
    let unordered =
        "#![forbid(unsafe_code)]\n\n#[derive(Clone, Debug)]\nstruct A;\n\nfn main() {}\n";
    fixture.write(main, unordered);
    let environment = [("PATH", path.as_str())];
    // The change's files: the one the working tree changed against HEAD,
    // develop's, its base.
    let said = fixture.xtask(&["format"], &environment);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(said.all().contains(&format!("fixed {main}")), "{said:?}");
    assert!(
        said.all()
            .contains("1 file(s) written, 0 left to mend by hand"),
        "{said:?}"
    );
    let fixed = std::fs::read_to_string(fixture.root().join(main)).expect("read");
    assert!(fixed.contains("#[derive(Debug, Clone)]"), "{fixed}");
    // A path named, and an option, which the task does not take.
    fixture.write(main, unordered);
    let said = fixture.xtask(&["format", "crates/atomos-xtask"], &environment);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(said.all().contains(&format!("fixed {main}")), "{said:?}");
    let said = fixture.xtask(&["format", "--all"], &environment);
    assert_eq!(said.code, Some(3), "{said:?}");
    // A path that names nothing is a misuse, as an option is.
    let said = fixture.xtask(&["format", "crates/none"], &environment);
    assert_eq!(said.code, Some(3), "{said:?}");
    assert!(
        said.all()
            .contains("crates/none names nothing in the working tree"),
        "{said:?}"
    );
    // A file no rule can read, which rustfmt does not reach: said, and one.
    let broken = "crates/atomos-xtask/src/broken.rs";
    fixture.write(broken, "fn (\n");
    let said = fixture.xtask(&["format", "crates"], &environment);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.all().contains(&format!("{broken}:0:0: ")), "{said:?}");
    assert!(said.all().contains("move it by hand"), "{said:?}");
    std::fs::remove_file(fixture.root().join(broken)).expect("removed");
    // One the fix puts in order and rustfmt refuses.
    fixture.write(main, "#[derive(Clone, Debug)]\nstruct A\nfn main() {}\n");
    let said = fixture.xtask(&["format", "crates"], &environment);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all()
            .contains(&format!("rustfmt could not format {main}")),
        "{said:?}"
    );
    // A machine whose PATH has Git and no rustfmt.
    fixture.write(main, unordered);
    let only_git = fixture.directory.path().join("only-git");
    std::fs::create_dir_all(&only_git).expect("made");
    let git = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .map(|directory| directory.join("git"))
        .find(|candidate| candidate.is_file())
        .expect("git on the PATH");
    std::os::unix::fs::symlink(git, only_git.join("git")).expect("linked");
    let said = fixture.xtask(
        &["format", "crates"],
        &[("PATH", &only_git.display().to_string())],
    );
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.all().contains("rustfmt"), "{said:?}");
    fixture.write(main, "fn main() {}\n");
    // A Rust file that is no text the fix can read.
    std::fs::write(
        fixture.root().join("crates/atomos-xtask/src/latin1.rs"),
        b"// caf\xe9\n",
    )
    .expect("written");
    let said = fixture.xtask(&["format", "crates"], &environment);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.all().contains("latin1.rs"), "{said:?}");
}
