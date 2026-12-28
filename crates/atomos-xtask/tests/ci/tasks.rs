// SPDX-License-Identifier: Apache-2.0

//! The driver's tasks beside its runs, each handed its arguments and
//! saying what it did or why it could not: a run's control groups ended,
//! the profiles settled, the records read off the machines' shares, the
//! manual's tasks handed to their own program, the form the rules hold
//! written by `cargo xtask fix`, the Unicode files taken in and the
//! tablets' facts asked of the release's archive.

use std::fmt::Write as _;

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

/// Verifies: REQ-CI-28. Technique: state-transition, fault-injection. Oracle:
/// specification.
/// §5d rules 24 and 25: `cargo xtask fix` puts the Rust of the files the
/// change touches, or of the paths named, in order, rustfmt over it; what
/// it cannot mend, a rustfmt that refuses or is not there, and a file it
/// cannot read each end in one (§10's exit codes).
#[test]
fn the_fix_puts_the_order_right_runs_rustfmt_and_says_what_it_could_not() {
    let fixture = Fixture::new(TOOLS);
    let path = fixture.conformant();
    let main = "crates/atomos-xtask/src/main.rs";
    let unordered =
        "#![forbid(unsafe_code)]\n\n#[derive(Clone, Debug)]\nstruct A;\n\nfn main() {}\n";
    fixture.write(main, unordered);
    let environment = [("PATH", path.as_str())];
    // The change's files: the one the working tree changed against HEAD,
    // develop's, its base.
    let said = fixture.xtask(&["fix"], &environment);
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
    let said = fixture.xtask(&["fix", "crates/atomos-xtask"], &environment);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(said.all().contains(&format!("fixed {main}")), "{said:?}");
    let said = fixture.xtask(&["fix", "--all"], &environment);
    assert_eq!(said.code, Some(3), "{said:?}");
    // A path that names nothing is a misuse, as an option is.
    let said = fixture.xtask(&["fix", "crates/none"], &environment);
    assert_eq!(said.code, Some(3), "{said:?}");
    assert!(
        said.all()
            .contains("crates/none names nothing in the working tree"),
        "{said:?}"
    );
    // A file no rule can read, which rustfmt does not reach: said, and one.
    let broken = "crates/atomos-xtask/src/broken.rs";
    fixture.write(broken, "fn (\n");
    let said = fixture.xtask(&["fix", "crates"], &environment);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.all().contains(&format!("{broken}:0:0: ")), "{said:?}");
    assert!(said.all().contains("move it by hand"), "{said:?}");
    std::fs::remove_file(fixture.root().join(broken)).expect("removed");
    // One the fix puts in order and rustfmt refuses.
    fixture.write(main, "#[derive(Clone, Debug)]\nstruct A\nfn main() {}\n");
    let said = fixture.xtask(&["fix", "crates"], &environment);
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
        &["fix", "crates"],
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
    let said = fixture.xtask(&["fix", "crates"], &environment);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.all().contains("latin1.rs"), "{said:?}");
}

/// Verifies: REQ-OUT-4. Technique: scenario, fault injection (the
/// Unicode Character Database's files fetched as published, one of them
/// not, and no directory named). Oracle: reference (each file's SHA-256 as
/// published computed apart), and specification (the exit codes of §10).
#[test]
fn the_unicode_task_takes_in_the_files_published_and_refuses_another() {
    let fixture = Fixture::new(TOOLS);
    let published = [
        (
            "DerivedGeneralCategory.txt",
            "e7ad384f5372545c476607113ccfdfb571138c3afcf12cfe2b776d657127b355",
        ),
        (
            "EastAsianWidth.txt",
            "6f23975a40fff969436716226adb44cab06cf0d58b2f6843b98c5a717a3bf9a7",
        ),
        (
            "emoji-data.txt",
            "97a8e90c76e4f5524ea3169718cea2773d25704a346785454650a87a1c087d2b",
        ),
        (
            "HangulSyllableType.txt",
            "8cf21479e5697bf1728aef490837d6f4186ce60d2fe4e06dd2a18271211374f0",
        ),
        (
            "DerivedCoreProperties.txt",
            "118bc71874a665d9223ce7d5e5d4c0f87615bfcc274e562fe9e51c06fd315ee6",
        ),
    ];
    let directory = atomos_conformance::character_database::DIRECTORY;
    let fetched = fixture.directory.path().join("fetched");
    std::fs::create_dir_all(&fetched).expect("made");
    let mut record = String::new();
    for (file, digest) in published {
        let _ = writeln!(
            record,
            "{file}\thttps://www.unicode.org/Public/18.0.0/ucd/{file}\t{digest}\tstale"
        );
        std::fs::copy(
            fixture.root().join(directory).join(file),
            fetched.join(file),
        )
        .expect("fetched");
    }
    fixture.write(&format!("{directory}sources.tsv"), &record);
    let fetched_path = fetched.to_str().expect("a UTF-8 path");
    let said = fixture.xtask(&["unicode", fetched_path], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.all()
            .contains(&format!("written {directory}sources.tsv")),
        "{said:?}"
    );
    let held = std::fs::read_to_string(fixture.root().join(directory).join("sources.tsv"))
        .expect("the record");
    assert!(
        !held.contains("stale"),
        "every held digest recorded: {held}"
    );
    std::fs::write(
        fetched.join("EastAsianWidth.txt"),
        "# EastAsianWidth-17.0.0.txt\n",
    )
    .expect("written");
    let said = fixture.xtask(&["unicode", fetched_path], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all()
            .contains("EastAsianWidth.txt is not the file Unicode published"),
        "{said:?}"
    );
    let said = fixture.xtask(&["unicode"], &[]);
    assert_eq!(said.code, Some(3), "{said:?}");
    assert!(
        said.all()
            .contains("usage: cargo xtask unicode <directory>"),
        "{said:?}"
    );
}

/// Verifies: REQ-COMPOSITOR-17. Technique: scenario (the task without an
/// archive, and with one that is not there). Oracle: specification (the
/// exit codes of §10: the usage's, and a failure said by its path).
#[test]
fn the_tablets_task_needs_the_release_s_archive() {
    let fixture = Fixture::new(TOOLS);
    let said = fixture.xtask(&["tablets"], &[]);
    assert_eq!(said.code, Some(3), "{said:?}");
    assert!(
        said.all().contains("usage: cargo xtask tablets <archive>"),
        "{said:?}"
    );
    let said = fixture.xtask(&["tablets", "libwacom-0.0.tar.xz"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
}
