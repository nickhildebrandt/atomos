// SPDX-License-Identifier: Apache-2.0

//! The sysroot as a run stands on it: laid by the gates before any job
//! that compiles, checked and laid by the setup, and a run that cannot lay
//! it starting no job.

use std::path::PathBuf;

use crate::common::Said;
use crate::{Fixture, TOOLS};

/// What the stand-in cargo is asked for the check.
const CHECK: &str = "--locked run --quiet --package atomos-sysroot-check\n";

/// And for the laying.
const LAY: &str = "--locked run --quiet --package atomos-manual-build -- sysroot lay\n";

/// A fixture whose cargo is a stand-in that notes what it was asked and
/// answers the check and the laying as each run tells it, each saying what
/// the real one says: the check a note where it ends 0 and the refusal of
/// a sysroot that is not there otherwise, the laying its note where it
/// ends 0; the clippy stage's job of its own, which compiles, passes; and,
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
    // The compositor's protocol code held to no reachable panic: the job
    // of the clippy stage that compiles.
    let panics = format!("--locked {}\n", atomos_ci::plan::WAYLAND_PANICS.join(" "));
    let ran = |arguments: &[&str], answers| stand_in.ran(arguments, answers);
    let (check_then_lay, failing) = (format!("{CHECK}{LAY}"), ("1", "1"));

    // No component pinned: nothing checked or laid, and the stage runs.
    let (said, cargo_asked) = ran(&["ci", "clippy"], failing);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(cargo_asked, panics);

    stand_in.pinned();
    // Found laid by the check: nothing laid, and the stage runs after.
    let (said, cargo_asked) = ran(&["ci", "clippy"], ("0", "1"));
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(cargo_asked, format!("{CHECK}{panics}"));
    assert!(said.all().contains("== clippy"), "{said:?}");
    // Not laid: laid, said by the laying alone, then the stage runs.
    let (said, cargo_asked) = ran(&["ci", "clippy"], ("1", "0"));
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(cargo_asked, format!("{check_then_lay}{panics}"));
    assert!(said.all().contains("== clippy"), "{said:?}");
    assert!(
        said.errors.contains("note: laid the sysroot at /s"),
        "{said:?}"
    );
    assert!(!said.errors.contains("no sysroot"), "{said:?}");
    // The check failing otherwise: said, nothing laid, no job.
    let (said, cargo_asked) = ran(&["ci", "clippy"], ("2", "0"));
    assert_eq!(said.code, Some(1), "{said:?}");
    assert_eq!(cargo_asked, CHECK);
    assert!(
        said.errors.contains("error: there is no sysroot at /s"),
        "{said:?}"
    );
    // Not laid, and not to be laid: no job.
    let (said, cargo_asked) = ran(&["ci", "clippy"], failing);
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
    let (said, cargo_asked) = ran(&["ci", "deps"], failing);
    assert_eq!(cargo_asked, "");
    assert!(said.all().contains("== deps"), "{said:?}");
    assert!(!said.errors.contains("sysroot"), "{said:?}");
}

/// Verifies: REQ-CI-6192. Technique: decision-table. Oracle: specification.
///
/// The setup checks the sysroot and lays it where it is not its pins,
/// saying a sysroot it lays by the laying's note alone -- no `error:`
/// line, and done (readmebuild: setup said "error: there is no sysroot"
/// and exited 0); with `--check` it only checks; for stages that compile
/// nothing, neither; `cargo xtask sysroot check` is the check alone: a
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
        (&["setup", "--check"], ("0", "1"), 0, CHECK.to_owned()),
        (&["setup", "--check"], ("1", "0"), 1, CHECK.to_owned()),
        (&["setup"], ("2", "0"), 1, CHECK.to_owned()),
        (&["setup", "--for", "deps"], failing, 0, String::new()),
        // And `cargo xtask sysroot check` is the check alone, its status
        // the task's.
        (&["sysroot", "check"], ("3", "0"), 3, CHECK.to_owned()),
    ] {
        let (said, cargo_asked) = stand_in.ran(arguments, answers);
        assert_eq!(said.code, Some(code), "{arguments:?}: {said:?}");
        assert_eq!(cargo_asked, expected, "{arguments:?}");
        // The check's refusal is said where nothing is laid after it, and
        // only there.
        let laying = !arguments.contains(&"--check") && answers.0 == "1";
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
    // A cargo that cannot be started.
    let said = stand_in
        .fixture
        .xtask(&["setup"], &[("CARGO", "/nonexistent/cargo")]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains("/nonexistent/cargo"), "{said:?}");
}
