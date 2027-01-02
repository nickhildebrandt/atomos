// SPDX-License-Identifier: Apache-2.0

//! The sysroot as a run stands on it: laid by the gates before any job
//! that compiles or generates a binding of it again, its time kept apart
//! from the jobs', checked and laid by the setup, and a run that cannot
//! lay it starting no job.

use std::path::PathBuf;

use crate::common::Said;
use crate::{Fixture, TOOLS};

/// What the stand-in cargo is asked for the check.
const CHECK: &str = "--locked run --quiet --package atomos-sysroot-check\n";

/// And for the laying.
const LAY: &str = "--locked run --quiet --package atomos-manual-build -- build sysroot\n";

/// A fixture whose cargo is a stand-in that notes what it was asked and
/// answers the check and the laying as each run tells it, each saying what
/// the real one says: the check a note where it ends 0 and the refusal of
/// a sysroot that is not there otherwise, the laying its note where it
/// ends 0; the clippy stage's jobs of its own, which compile, pass; and,
/// unrecorded, the sanitizers' targets' check: a graph of no package, and
/// their check passed.
struct SysrootStandIn {
    fixture: Fixture,
    cargo: PathBuf,
    asked: PathBuf,
}

impl SysrootStandIn {
    fn new() -> Self {
        let fixture = Fixture::new(TOOLS);
        let cargo = fixture.directory.path().join("cargo");
        let asked = fixture.directory.path().join("asked");
        atomos_testkit::executable::write(
            &cargo,
            "#!/bin/sh\ncase \"$*\" in\n\
             metadata*|\"--locked metadata\"*) echo '{\"packages\":[],\"workspace_members\":[],\"resolve\":{\"nodes\":[]}}'; \
             exit 0 ;;\n\
             check*|\"--locked check\"*) exit 0 ;;\nesac\n\
             echo \"$*\" >> \"$FIXTURE_ASKED\"\ncase \"$*\" in\n\
             *atomos-sysroot-check)\n\
             if [ \"$FIXTURE_CHECKED\" = 0 ]; then echo 'note: the sysroot at /s is its pins' >&2;\n\
             else echo 'error: there is no sysroot at /s' >&2; fi\n\
             exit \"$FIXTURE_CHECKED\" ;;\n\
             \"--locked clippy\"*) exit 0 ;;\n\
             *) if [ \"$FIXTURE_LAID\" = 0 ]; then echo 'note: laid the sysroot at /s' >&2; fi\n\
             exit \"$FIXTURE_LAID\" ;;\nesac\n",
            0o755,
        );
        Self {
            fixture,
            cargo,
            asked,
        }
    }

    /// The task `arguments` run, the check ending `checked` and the laying
    /// `laid`: what it said, and what cargo was asked, a line each.
    fn ran(&self, arguments: &[&str], (checked, laid): (&str, &str)) -> (Said, String) {
        std::fs::write(&self.asked, "").expect("emptied");
        let said = self.fixture.xtask(
            arguments,
            &[
                ("CARGO", self.cargo.to_str().expect("a path in UTF-8")),
                (
                    "FIXTURE_ASKED",
                    self.asked.to_str().expect("a path in UTF-8"),
                ),
                ("FIXTURE_CHECKED", checked),
                ("FIXTURE_LAID", laid),
            ],
        );
        (said, std::fs::read_to_string(&self.asked).expect("read"))
    }

    /// The workspace pinning a component, so that it has a sysroot.
    fn pinned(&self) {
        self.fixture
            .write("crates/atomos-sysroot/data/openzfs.pin", "");
    }
}

#[test]
fn a_sysroot_is_laid_before_any_job_that_compiles() {
    // Requirement: the gates lay the sysroot by themselves, and a sysroot
    // not laid starts no job that compiles (zfssysroot, item 3); a sysroot
    // laid is only checked, by the program on its own crate, never by
    // building the program that lays one (ruling 2); a sysroot laid is
    // said by the laying's notes, never by the check's refusal before it,
    // and a check that fails otherwise is said and lays nothing
    // (REQ-CI-6192). Technique: a workspace that pins a component, the
    // programs stood in for ([`SysrootStandIn`]). Oracle: what cargo was
    // asked, in its order, the exit status and what is said.
    let stand_in = SysrootStandIn::new();
    // The crates held free of reachable panics: the jobs of the clippy
    // stage that compile, a row each. They start side by side, so the
    // lines they ask come in either order after the sysroot's: held to
    // the table's rows as a set.
    let mut panics: Vec<String> = atomos_ci::plan::PANIC_FREE
        .iter()
        .map(|row| format!("--locked {}", row.arguments().join(" ")))
        .collect();
    panics.sort_unstable();
    let panics_after = |asked: &str, before: &str| {
        let Some(rest) = asked.strip_prefix(before) else {
            panic!("{before:?} first: {asked:?}");
        };
        let mut lines: Vec<String> = rest.lines().map(str::to_owned).collect();
        lines.sort_unstable();
        assert_eq!(lines, panics, "{asked:?}");
    };
    let ran = |arguments: &[&str], answers| stand_in.ran(arguments, answers);
    let (check_then_lay, failing) = (format!("{CHECK}{LAY}"), ("1", "1"));

    // No component pinned: nothing checked or laid, and the stage runs.
    let (said, cargo_asked) = ran(&["test", "clippy"], failing);
    assert_eq!(said.code, Some(0), "{said:?}");
    panics_after(cargo_asked.as_str(), "");

    stand_in.pinned();
    // Found laid by the check: nothing laid, and the stage runs after.
    let (said, cargo_asked) = ran(&["test", "clippy"], ("0", "1"));
    assert_eq!(said.code, Some(0), "{said:?}");
    panics_after(cargo_asked.as_str(), CHECK);
    assert!(said.all().contains("== clippy"), "{said:?}");
    // Not laid: laid, said by the laying alone, then the stage runs.
    let (said, cargo_asked) = ran(&["test", "clippy"], ("1", "0"));
    assert_eq!(said.code, Some(0), "{said:?}");
    panics_after(cargo_asked.as_str(), check_then_lay.as_str());
    assert!(said.all().contains("== clippy"), "{said:?}");
    assert!(
        said.errors.contains("note: laid the sysroot at /s"),
        "{said:?}"
    );
    assert!(!said.errors.contains("no sysroot"), "{said:?}");
    // The check failing otherwise: said, nothing laid, no job.
    let (said, cargo_asked) = ran(&["test", "clippy"], ("2", "0"));
    assert_eq!(said.code, Some(1), "{said:?}");
    assert_eq!(cargo_asked, CHECK);
    assert!(
        said.errors.contains("error: there is no sysroot at /s"),
        "{said:?}"
    );
    // Not laid, and not to be laid: no job.
    let (said, cargo_asked) = ran(&["test", "clippy"], failing);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert_eq!(cargo_asked, check_then_lay);
    assert!(
        said.errors.contains(
            "the sysroot is not laid, so the run starts no job: its check or its laying said \
             why, above"
        ),
        "{said:?}"
    );
    assert!(!said.all().contains("== "), "no stage ran: {said:?}");
    // A stage that compiles nothing needs none: its jobs run, whatever
    // they find in a fixture that is no workspace.
    let (said, cargo_asked) = ran(&["test", "deps"], failing);
    assert_eq!(cargo_asked, "");
    assert!(said.all().contains("== deps"), "{said:?}");
    assert!(!said.errors.contains("sysroot"), "{said:?}");
}

/// Verifies: REQ-CI-6186, REQ-CI-640, REQ-CI-6192. Requirement: a run that
/// holds the bindings' job where it generates a binding of the sysroot's
/// again lays the sysroot before its first job, and the job only asks it,
/// so that a laying's build is never a job's time (decision 0358 runs a
/// stage that took more than twice its level again), and keeps what that
/// took apart from the jobs' time; a sysroot not to be laid starts no job;
/// the job refused by the sysroot names the run's laying at fault; the
/// task, outside any run, holds it as the run does before it asks it,
/// writes nothing over one it could not lay, and names its own laying at
/// fault. Technique: state transition of the sysroot (laid, not laid, not
/// to be laid) under the deps stage and the task, the programs stood in for
/// ([`SysrootStandIn`]), every job run to its end, whatever the fixture's
/// own find. Oracle: what cargo was asked, in its order, the exit status,
/// what is said and the run's events.
#[test]
fn a_sysroot_a_binding_reads_is_laid_by_the_run_before_its_jobs_and_by_the_task() {
    // What the bindings' job asks of the sysroot: its components.
    const ASKED: &str = "--locked run --quiet --package atomos-sysroot-check -- components\n";
    let stand_in = SysrootStandIn::new();
    stand_in.pinned();
    stand_in
        .fixture
        .write("crates/atomos-zfs/src/raw/ffi.rs", "// The binding.\n");
    let (check_then_lay, failing) = (format!("{CHECK}{LAY}"), ("1", "1"));
    let every_job = ["test", "--keep-going", "deps"];
    let (said, cargo_asked) = stand_in.ran(&every_job, ("1", "0"));
    assert_eq!(cargo_asked, format!("{check_then_lay}{ASKED}"), "{said:?}");
    kept_apart_from_the_jobs(
        &stand_in.fixture.directory.path().join("target/ci"),
        &said.all(),
    );
    // Found laid: only checked, then asked; the answer's refusal fails the
    // job, which names the run's laying at fault.
    let (said, cargo_asked) = stand_in.ran(&every_job, ("0", "1"));
    assert_eq!(cargo_asked, format!("{CHECK}{ASKED}"));
    assert!(
        said.all().contains("so the run's laying is at fault"),
        "{said:?}"
    );
    // Not to be laid: no job.
    let (said, cargo_asked) = stand_in.ran(&every_job, failing);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert_eq!(cargo_asked, check_then_lay);
    assert!(!said.all().contains("== "), "no stage ran: {said:?}");
    // `cargo xtask build binding`, outside any run, holds the sysroot as the run
    // does before it asks it: not its pins, laid and said by the laying
    // alone, then asked (the stand-in's answer names no sysroot, so the
    // task ends there).
    let task = ["build", "binding", "atomos-zfs"];
    let (said, cargo_asked) = stand_in.ran(&task, ("1", "0"));
    assert_eq!(said.code, Some(1), "{said:?}");
    assert_eq!(cargo_asked, format!("{check_then_lay}{ASKED}"), "{said:?}");
    assert!(
        said.errors.contains("note: laid the sysroot at /s"),
        "{said:?}"
    );
    assert!(!said.errors.contains("no sysroot at /s"), "{said:?}");
    // Not to be laid: nothing asked after, and nothing written.
    let (said, cargo_asked) = stand_in.ran(&task, failing);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert_eq!(cargo_asked, check_then_lay, "{said:?}");
    assert!(
        said.errors.contains(
            "the sysroot is not laid, so no binding is written: its check or its laying said \
             why, above"
        ),
        "{said:?}"
    );
    // Found its pins by the check, refused by the answer: the task names
    // its own laying at fault.
    let (said, cargo_asked) = stand_in.ran(&task, ("0", "1"));
    assert_eq!(said.code, Some(1), "{said:?}");
    assert_eq!(cargo_asked, format!("{CHECK}{ASKED}"), "{said:?}");
    assert!(
        said.errors
            .contains("before it asked, so its laying is at fault"),
        "{said:?}"
    );
}

/// What the holding of the sysroot took, kept apart from the jobs' time in
/// the one run under `runs`, whose driver said `all`: a line of its own
/// after the run's opening, and a note of its times, outside stage 1's
/// bound.
fn kept_apart_from_the_jobs(runs: &std::path::Path, all: &str) {
    let [run]: [std::fs::DirEntry; 1] = std::fs::read_dir(runs)
        .expect("the runs")
        .flatten()
        .collect::<Vec<_>>()
        .try_into()
        .expect("one run");
    let events = std::fs::read_to_string(run.path().join("events.jsonl")).expect("its events");
    let line = events.lines().nth(1).expect("a second line");
    assert!(
        line.starts_with(r#"{"event":"sysroot","laid":true,"clock":"#),
        "{events}"
    );
    assert!(
        all.contains("the sysroot checked and laid before the first job: "),
        "{all}"
    );
}

/// Verifies: REQ-CI-6192. Technique: decision-table. Oracle: specification.
///
/// The setup checks the sysroot and lays it where it is not its pins,
/// saying a sysroot it lays by the laying's note alone -- no `error:`
/// line, and done (readmebuild: setup said "error: there is no sysroot"
/// and exited 0); `cargo xtask doctor` only checks; for stages that compile
/// nothing, neither; `cargo xtask validate sysroot` is the check alone: a
/// table over the task, its words and the two programs' answers, the
/// programs stood in for ([`SysrootStandIn`]), held to what cargo was
/// asked, the exit status and what is said.
#[test]
fn the_setup_lays_a_sysroot_not_its_pins_and_says_it_by_the_laying_alone() {
    let stand_in = SysrootStandIn::new();
    stand_in.pinned();
    let check_then_lay = format!("{CHECK}{LAY}");
    let failing = ("1", "1");
    for (arguments, answers, code, expected) in [
        (&["setup"][..], ("0", "1"), 0, CHECK.to_owned()),
        (&["setup"], ("1", "0"), 0, check_then_lay.clone()),
        (&["setup"], failing, 1, check_then_lay.clone()),
        (&["doctor"], ("0", "1"), 0, CHECK.to_owned()),
        (&["doctor"], ("1", "0"), 1, CHECK.to_owned()),
        (&["setup"], ("2", "0"), 1, CHECK.to_owned()),
        (&["setup", "--for", "deps"], failing, 0, String::new()),
        // And `cargo xtask validate sysroot` is the check alone, its status
        // the task's.
        (&["validate", "sysroot"], ("3", "0"), 3, CHECK.to_owned()),
    ] {
        let (said, cargo_asked) = stand_in.ran(arguments, answers);
        assert_eq!(said.code, Some(code), "{arguments:?}: {said:?}");
        assert_eq!(cargo_asked, expected, "{arguments:?}");
        // The check's refusal is said where nothing is laid after it, and
        // only there.
        let laying = arguments.first() == Some(&"setup") && answers.0 == "1";
        assert_eq!(
            said.errors.contains("error: there is no sysroot at /s"),
            answers.0 != "0" && !laying,
            "{arguments:?} {answers:?}: {said:?}"
        );
    }
    // A target without a sysroot, set up: the laying's note, no error, and
    // the setup done.
    let (said, _) = stand_in.ran(&["setup"], ("1", "0"));
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.errors.contains("note: laid the sysroot at /s"),
        "{said:?}"
    );
    assert!(
        !said.all().lines().any(|line| line.starts_with("error:")),
        "{said:?}"
    );
    // A cargo that cannot be started: the setup fails, a run fails before
    // its first job, and the binding task before it writes, each naming it.
    for arguments in [
        &["setup"][..],
        &["test", "clippy"],
        &["build", "binding", "atomos-zfs"],
    ] {
        let said = stand_in
            .fixture
            .xtask(arguments, &[("CARGO", "/nonexistent/cargo")]);
        assert_eq!(said.code, Some(1), "{arguments:?}: {said:?}");
        assert!(said.errors.contains("/nonexistent/cargo"), "{said:?}");
        assert!(
            arguments == ["setup"] || !said.all().contains("== "),
            "no stage ran: {said:?}"
        );
    }
}
