// SPDX-License-Identifier: Apache-2.0

//! The sysroot as a run stands on it: laid by the gates before any job
//! that compiles, checked and laid by the setup, and a run that cannot lay
//! it starting no job.

use crate::{Fixture, TOOLS};

#[test]
fn a_sysroot_is_laid_before_any_job_that_compiles_and_by_the_setup() {
    // Requirement: the gates lay the sysroot by themselves, and a sysroot
    // not laid starts no job that compiles (zfssysroot, item 3); a sysroot
    // laid is only checked, by the program on its own crate, never by
    // building the program that lays one (ruling 2). Technique: a
    // workspace that pins a component, and a cargo of the test's own that
    // says what it was asked and answers the check and the laying as told,
    // and the clippy stage's job of its own, which compiles, as passed --
    // and, unrecorded, the sanitizers' targets' check: a graph of no
    // package, and their check passed.
    // Oracle: what it was asked, in its order, the exit status and what is
    // said.
    const CHECK: &str = "run --quiet --package atomos-sysroot-check\n";
    const LAY: &str = "run --quiet --package atomos-manual-build -- sysroot lay\n";
    let fixture = Fixture::new(TOOLS);
    let cargo = fixture.directory.path().join("cargo");
    let asked = fixture.directory.path().join("asked");
    atomos_testkit::executable::write(
        &cargo,
        "#!/bin/sh\ncase \"$*\" in\n\
         metadata*) echo '{\"packages\":[],\"workspace_members\":[],\"resolve\":{\"nodes\":[]}}'; \
         exit 0 ;;\n\
         check*) exit 0 ;;\nesac\n\
         echo \"$*\" >> \"$FIXTURE_ASKED\"\ncase \"$*\" in\n\
         *atomos-sysroot-check) exit \"$FIXTURE_CHECKED\" ;;\n\
         clippy*) exit 0 ;;\n\
         *) exit \"$FIXTURE_LAID\" ;;\nesac\n",
        0o755,
    );
    // The compositor's protocol code held to no reachable panic: the job
    // of the clippy stage that compiles.
    let panics = format!("{}\n", atomos_ci::plan::WAYLAND_PANICS.join(" "));
    let ran = |arguments: &[&str], (checked, laid): (&str, &str)| {
        std::fs::write(&asked, "").expect("emptied");
        let said = fixture.xtask(
            arguments,
            &[
                ("CARGO", cargo.to_str().expect("a path in UTF-8")),
                ("FIXTURE_ASKED", asked.to_str().expect("a path in UTF-8")),
                ("FIXTURE_CHECKED", checked),
                ("FIXTURE_LAID", laid),
            ],
        );
        (said, std::fs::read_to_string(&asked).expect("read"))
    };
    let (check_then_lay, failing) = (format!("{CHECK}{LAY}"), ("1", "1"));

    // No component pinned: nothing checked or laid, and the stage runs.
    let (said, cargo_asked) = ran(&["ci", "clippy"], failing);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(cargo_asked, panics);

    fixture.write("crates/atomos-sysroot/data/openzfs.pin", "");
    // Found laid by the check: nothing laid, and the stage runs after.
    let (said, cargo_asked) = ran(&["ci", "clippy"], ("0", "1"));
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(cargo_asked, format!("{CHECK}{panics}"));
    assert!(said.all().contains("== clippy"), "{said:?}");
    // Not laid: laid, then the stage runs.
    let (said, cargo_asked) = ran(&["ci", "clippy"], ("1", "0"));
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(cargo_asked, format!("{check_then_lay}{panics}"));
    assert!(said.all().contains("== clippy"), "{said:?}");
    // Not laid, and not to be laid: no job.
    let (said, cargo_asked) = ran(&["ci", "clippy"], failing);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert_eq!(cargo_asked, check_then_lay);
    assert!(
        said.errors.contains(
            "the sysroot is not laid, so the run starts no job: `cargo xtask sysroot lay` said why"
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

    // The setup checks it and lays it where it is not; with --check it only
    // checks; for stages that compile nothing, neither.
    for (arguments, answers, code, expected) in [
        (&["setup"][..], ("0", "1"), 0, CHECK.to_owned()),
        (&["setup"], ("1", "0"), 0, check_then_lay.clone()),
        (&["setup"], failing, 1, check_then_lay.clone()),
        (&["setup", "--check"], ("0", "1"), 0, CHECK.to_owned()),
        (&["setup", "--check"], ("1", "0"), 1, CHECK.to_owned()),
        (&["setup", "--for", "deps"], failing, 0, String::new()),
        // And `cargo xtask sysroot check` is the check alone, its status
        // the task's.
        (&["sysroot", "check"], ("3", "0"), 3, CHECK.to_owned()),
    ] {
        let (said, cargo_asked) = ran(arguments, answers);
        assert_eq!(said.code, Some(code), "{arguments:?}: {said:?}");
        assert_eq!(cargo_asked, expected, "{arguments:?}");
    }
    // A cargo that cannot be started.
    let said = fixture.xtask(&["setup"], &[("CARGO", "/nonexistent/cargo")]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains("/nonexistent/cargo"), "{said:?}");
}
