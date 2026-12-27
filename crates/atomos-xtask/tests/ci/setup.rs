// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask setup`, end to end: a machine that lacks a tool starts no
//! job and names it; the fold's merge drivers held only where a whole
//! checkout is checked; and a signal to the setup ends the install it runs
//! and whatever that install started.

use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

use crate::{Fixture, TOOLS, gone};

#[test]
fn a_machine_that_lacks_a_tool_starts_no_job_and_names_it() {
    let fixture = Fixture::new(&format!(
        "{TOOLS}cargo\tatomos-no-such-tool\t1.0.0\tcontract\tci/host-setup.sh\tnothing\n"
    ));
    let said = fixture.xtask(&["ci", "clippy", "contract"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    let all = said.all();
    assert!(
        all.contains("this machine lacks 1 thing(s) the run needs, so it starts no job"),
        "{all}"
    );
    assert!(
        all.contains("cargo atomos-no-such-tool 1.0.0: not found along PATH"),
        "{all}"
    );
    assert!(all.contains("cargo xtask setup"), "{all}");
    assert!(!all.contains("== "), "no stage ran: {all}");
    // A stage that needs nothing of it runs.
    assert_eq!(fixture.xtask(&["ci", "clippy"], &[]).code, Some(0));
    // The setup says the same, and with --check installs nothing: a tool
    // lacking fails a checkout's check and a stage's, named last.
    for arguments in [
        &["setup", "--check"][..],
        &["setup", "--check", "--for", "contract"],
    ] {
        let said = fixture.xtask(arguments, &[]);
        assert_eq!(said.code, Some(1), "{arguments:?}: {said:?}");
        assert_eq!(
            said.errors.lines().last(),
            Some(
                "error: the check fails: this machine lacks 1 thing(s) of ci/tools.tsv a setup \
                 can give: cargo atomos-no-such-tool 1.0.0"
            ),
            "{arguments:?}: {said:?}"
        );
    }
}

/// Verifies: REQ-CI-381. Technique: partition -- a check with `--for` and
/// without, the setup, a driver of another command. Oracle: the brief
/// setupscope and decision 0252 (amended 2026-12-28).
#[test]
fn a_clone_without_the_merge_drivers_fails_only_a_whole_checkout_s_check() {
    // A clone has its tools and lacks the repository's merge drivers,
    // which no clone carries over: a machine set up for stages is not
    // held to them, since no stage merges in the checkout, and says so;
    // the check of a whole checkout fails, naming each last; the setup
    // writes them, and the check holds after it.
    let ready = Fixture::new(TOOLS);
    let said = ready.xtask(&["setup", "--check", "--for", "all"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.all().contains(
            "this repository's configuration lacks the fold's merge drivers, needed only where \
             Git merges in this checkout -- a fold, a merge, a pick or a rebase -- which none of \
             the stages named does: merge.atomos-rows.driver is not defined;"
        ),
        "{said:?}"
    );
    let said = ready.xtask(&["setup", "--check"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all()
            .contains("this machine has everything of ci/tools.tsv a setup can give"),
        "{said:?}"
    );
    assert_eq!(
        said.errors.lines().last(),
        Some(
            "error: the check fails: this repository's configuration lacks the fold's merge \
             drivers, which a checkout set up without --for is held to, since Git runs them at \
             every merge, pick and rebase in it: merge.atomos-rows.driver is not defined; \
             merge.atomos-locks.driver is not defined; merge.atomos-numbers.driver is not \
             defined; merge.atomos-derived.driver is not defined; `cargo xtask setup` writes \
             them"
        ),
        "{said:?}"
    );
    let said = ready.xtask(&["setup"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.all().contains(
            "the fold's merge drivers written into this repository's configuration, where \
             merge.atomos-rows.driver is not defined;"
        ),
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
    // The setup writes it over, saying what it replaced.
    let said = ready.xtask(&["setup"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.all().contains(
            "the fold's merge drivers written into this repository's configuration, where \
             merge.atomos-rows.driver is `cat %A`, not the fold's"
        ),
        "{said:?}"
    );
}

/// Verifies: REQ-CI-6118. Technique: error guessing -- `Ctrl-C` while
/// the setup's `cargo install` runs, in a group of its own the terminal's
/// signal does not reach. Oracle: specification -- the driver notes the
/// signal, ends the install's group, and fails, said; no installer runs
/// on.
#[test]
fn a_signal_to_the_setup_ends_the_install_it_runs() {
    let fixture = Fixture::new(&format!(
        "{TOOLS}cargo\tatomos-no-such-tool\t1.0.0\tall\tci/host-setup.sh\tthe test's install\n"
    ));
    let bin = fixture.directory.path().join("bin");
    std::fs::create_dir_all(&bin).expect("made");
    let left = fixture.directory.path().join("left");
    // The install starts a program of its own and asks the driver, its
    // parent, to end, as the terminal's Ctrl-C would.
    atomos_testkit::executable::write(
        bin.join("cargo"),
        format!(
            "#!/bin/sh\nsleep {0} & echo $! > {1}\nkill -INT $PPID\nsleep {0}\n",
            Timeout::Answer.duration().as_secs(),
            left.display()
        ),
        0o755,
    );
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let said = fixture.xtask(&["setup"], &[("PATH", &path)]);
    assert_eq!(
        said.code,
        Some(1),
        "ended by itself, not by the signal: {said:?}"
    );
    assert!(
        said.errors
            .contains("cargo install --locked atomos-no-such-tool --version 1.0.0 was ended, as the program that started it was asked to end by signal"),
        "{said:?}"
    );
    gone(
        "the program the install started",
        std::fs::read_to_string(&left).expect("its number").trim(),
    );
}
