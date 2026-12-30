// SPDX-License-Identifier: Apache-2.0

//! atomos's sysroot (`atomos-sysroot`, roadmap M24.8), laid before
//! anything reads it: by every run of the pipeline whose stages compile
//! against it, or whose binding job will ask it for a binding's headers
//! ([`crate::binding::asks_the_sysroot`]) -- before the run's jobs, never
//! inside one's time --, by `cargo xtask setup`, by `cargo xtask binding`
//! and by a release build that compiles: on every machine, with no step by
//! hand.
//!
//! The driver links nothing of the product, and no cryptography (§4): it
//! starts programs. First the check, `atomos-sysroot-check`, a program
//! that links the sysroot's own crate alone, so that a sysroot already laid
//! costs the compile of the two crates and a read of its files; only where
//! it is not its pins, the laying, `cargo xtask sysroot lay`, the program
//! that links the build facility (`atomos-manual-build`), which lays it
//! from the facility's results, kept or built. A workspace that pins no
//! component has no sysroot, and nothing is started for it.
//!
//! A sysroot laid is said by the laying, in notes ("laying openzfs: there
//! is no sysroot at ...", "laid the sysroot at ..."): where the check ends
//! with its status for a sysroot not its pins and the laying follows, its
//! refusal is not said, as it is no error where laying it is what was asked
//! ([`laid`]).

use std::path::Path;
use std::time::Duration;

use atomos_output::Output;

use crate::process::{self, Exit, Program};

/// How long `atomos-sysroot-check` may take to answer: cargo's build of it
/// and of the crates it links where they are not yet built, then a read of
/// every file of the sysroot.
pub const CHECKED_WITHIN: Duration = Duration::from_mins(30);

/// How long the laying of the sysroot may take: cargo's build of the
/// program that links the build facility, then the facility's results laid,
/// kept or built -- about five minutes on a build VM with them kept
/// (2026-12-27), the rest for a component's build. Past it the laying is
/// ended with its group and said, never waited for on.
pub const LAYING_DEADLINE: Duration = Duration::from_mins(60);

/// The status `atomos-sysroot-check` ends with where the sysroot is not
/// its pins.
pub const NOT_ITS_PINS: Exit = Exit::Code(1);

/// Where the workspace pins its sysroot's components, a file each: the
/// crate that checks a build against them carries them.
pub const PINS: &str = "crates/atomos-sysroot/data";

/// What a pin's file is named with.
const PINNED: &str = ".pin";

/// Whether the workspace at `root` has a sysroot: a component pinned.
#[must_use]
pub fn declared(root: &Path) -> bool {
    std::fs::read_dir(root.join(PINS)).is_ok_and(|entries| {
        entries
            .flatten()
            .any(|entry| entry.file_name().to_string_lossy().ends_with(PINNED))
    })
}

/// What `cargo xtask <arguments>` runs for a task that links the product:
/// the program that holds it, built in the product's own debug profile
/// beside the crates it links, in the workspace at `root`.
#[must_use]
pub fn handed(root: &Path, arguments: &[&str]) -> Program {
    Program::cargo()
        .args(["run", "--quiet", "--package", "atomos-manual-build", "--"])
        .args(arguments)
        .current_dir(root)
}

/// The program that says whether the sysroot of the workspace at `root` is
/// its pins, `atomos-sysroot-check`, built beside the crates it links: what
/// `cargo xtask sysroot check` runs.
#[must_use]
pub fn checking(root: &Path) -> Program {
    Program::cargo()
        .args(["run", "--quiet", "--package", "atomos-sysroot-check"])
        .current_dir(root)
}

/// The program that lays the sysroot of the workspace at `root`.
#[must_use]
pub fn laying(root: &Path) -> Program {
    handed(root, &["sysroot", "lay"])
}

/// Whether the sysroot of the workspace at `root` is its pins, where the
/// workspace has one ([`declared`]): as [`checking`] finds it, or else --
/// unless `check`, which only looks -- once [`laying`] laid it within
/// [`LAYING_DEADLINE`] ([`laid`]). The one way every command that needs
/// the sysroot checks and lays it: the driver before a run's jobs, the
/// setup, and `cargo xtask binding`.
///
/// # Errors
///
/// As [`laid`]'s.
pub fn laid_in(root: &Path, check: bool, output: &Output) -> Result<bool, process::Error> {
    if !declared(root) {
        return Ok(true);
    }
    laid(
        (&checking(root), &laying(root)),
        check,
        LAYING_DEADLINE,
        output,
    )
}

/// Whether the sysroot is its pins, as `checking` finds it, or else --
/// unless `check`, which only looks -- once `laying` laid it within
/// `within`, where the check ended with [`NOT_ITS_PINS`]: any other
/// failure, cargo's build of the check among them, is no sysroot to lay.
/// What the check said is relayed, but where the laying follows: the
/// laying says what it lays, and why, in notes, and the check's refusal
/// would be an error said of what is being mended.
///
/// # Errors
///
/// A program could not be run, the check did not answer within
/// [`CHECKED_WITHIN`], or the laying ran past `within` and was ended with
/// its group.
pub fn laid(
    (checking, laying): (&Program, &Program),
    check: bool,
    within: Duration,
    output: &Output,
) -> Result<bool, process::Error> {
    let checked = checking.output(CHECKED_WITHIN)?;
    let lays = !check && checked.exit == NOT_ITS_PINS;
    if !lays {
        output.relayed(&checked.output);
        output.relayed(&checked.errors);
    }
    if checked.exit.success() {
        return Ok(true);
    }
    Ok(lays && laying.run_in_place_within(within)?.success())
}

/// The word `atomos-sysroot-check` answers its components by
/// (`atomos_sysroot::ANSWER`).
const ANSWER: &str = "components";

/// The program that answers, once the sysroot of the workspace at `root`
/// is its pins, the sysroot and each component's release and pin --
/// `atomos-sysroot-check components`, built as [`checking`] builds it --
/// which the generator of the bindings reads ([`crate::binding`]).
#[must_use]
pub fn answering(root: &Path) -> Program {
    checking(root).args(["--", ANSWER])
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_output::Output;
    use atomos_testkit::timeout::Timeout;

    use super::{LAYING_DEADLINE, PINS, answering, checking, declared, laid, laid_in, laying};
    use crate::process::Program;

    /// Verifies: REQ-CI-6192. Technique: state-transition, fault-injection. Oracle: specification.
    ///
    /// Over the check's three answers -- its pins, not its pins, failed
    /// otherwise -- with and without `check`, the programs stood in for:
    /// laid only where the check ended with its status for a sysroot not
    /// its pins and only looking was not asked, and the check's words said
    /// everywhere but where the laying follows them.
    #[test]
    fn a_sysroot_not_its_pins_is_laid_and_said_by_the_laying_alone() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let mark = scratch.path().join("laid");
        let program = |name: &str, script: &str| {
            let path = scratch.path().join(name);
            atomos_testkit::executable::write(&path, format!("#!/bin/sh\n{script}"), 0o755);
            Program::new(path)
        };
        let laying = program("laying", &format!("echo laid >>'{}'\n", mark.display()));
        let checking = |status: u8| {
            program(
                &format!("checking-{status}"),
                &format!("echo 'error: there is no sysroot at /s' >&2\nexit {status}\n"),
            )
        };
        let its_pins = program(
            "its-pins",
            "echo 'note: the sysroot at /s is its pins' >&2\n",
        );
        for (checked, check, whole, lays, said) in [
            (
                &its_pins,
                false,
                true,
                false,
                "note: the sysroot at /s is its pins\n",
            ),
            (
                &its_pins,
                true,
                true,
                false,
                "note: the sysroot at /s is its pins\n",
            ),
            (&checking(1), false, true, true, ""),
            (
                &checking(1),
                true,
                false,
                false,
                "error: there is no sysroot at /s\n",
            ),
            (
                &checking(2),
                false,
                false,
                false,
                "error: there is no sysroot at /s\n",
            ),
        ] {
            let _ = std::fs::remove_file(&mark);
            let (output, kept) = Output::kept(false);
            let answer = laid((checked, &laying), check, LAYING_DEADLINE, &output).expect("run");
            let case = format!("{} {check}", checked.said());
            assert_eq!(answer, whole, "{case}");
            assert_eq!(mark.exists(), lays, "{case}");
            assert_eq!(kept.status(), said, "{case}");
        }
        let failing = program("failing", "exit 1\n");
        assert_eq!(
            laid(
                (&checking(1), &failing),
                false,
                LAYING_DEADLINE,
                &Output::kept(false).0
            )
            .ok(),
            Some(false),
            "a laying that fails"
        );
        assert!(
            laid(
                (&Program::new("/nonexistent/check"), &laying),
                false,
                LAYING_DEADLINE,
                &Output::kept(false).0
            )
            .is_err()
        );
    }

    /// Verifies: REQ-CI-6192, REQ-CI-6208. Technique: fault injection, a
    /// laying stood in for that hangs past its deadline. Oracle:
    /// specification -- a laying is held to its deadline: ended there with
    /// its group and said as having run past it, never waited for on, so
    /// that no run, setup or task waits for a stalled build without end.
    #[test]
    fn a_laying_past_its_deadline_is_ended_and_said() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let program = |name: &str, script: &str| {
            let path = scratch.path().join(name);
            atomos_testkit::executable::write(&path, format!("#!/bin/sh\n{script}"), 0o755);
            Program::new(path)
        };
        let checking = program("checking", "exit 1\n");
        let hanging = program(
            "hanging",
            &format!("sleep {}\n", Timeout::Answer.duration().as_secs()),
        );
        let started = std::time::Instant::now();
        let error = laid(
            (&checking, &hanging),
            false,
            Duration::from_millis(300),
            &Output::kept(false).0,
        )
        .expect_err("held to its deadline");
        assert!(
            matches!(error, crate::process::Error::Overran { .. }),
            "{}",
            atomos_error::said(&error)
        );
        let said = atomos_error::said(&error);
        assert!(
            said.ends_with("ran past its deadline of 0 s and was ended"),
            "{said}"
        );
        assert!(
            started.elapsed() < Timeout::Answer.duration(),
            "{:?}",
            started.elapsed()
        );
    }

    /// Verifies: REQ-CI-6208. Technique: equivalence partitioning, a
    /// workspace that pins no component. Oracle: specification -- one
    /// without a sysroot has nothing to check or lay, and none is started.
    #[test]
    fn a_workspace_without_a_sysroot_is_neither_checked_nor_laid() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (output, kept) = Output::kept(false);
        assert_eq!(laid_in(directory.path(), false, &output).ok(), Some(true));
        assert_eq!(kept.status(), "", "nothing started, nothing said");
    }

    #[test]
    fn a_workspace_has_a_sysroot_where_it_pins_a_component() {
        // Requirement: a sysroot is laid where the workspace has one.
        // Technique: the three states of the pins' directory. Oracle: a
        // pin is a `.pin` file there.
        let directory = tempfile::tempdir().expect("a directory");
        assert!(!declared(directory.path()), "no directory");
        let pins = directory.path().join(PINS);
        std::fs::create_dir_all(&pins).expect("made");
        std::fs::write(pins.join("README"), b"").expect("written");
        assert!(!declared(directory.path()), "no pin in it");
        std::fs::write(pins.join("openzfs.pin"), b"").expect("written");
        assert!(declared(directory.path()));
    }

    #[test]
    fn the_sysroot_is_checked_by_its_own_crate_and_laid_by_the_program_that_links_the_facility() {
        // Requirement: the driver links nothing of the product (CONTRIBUTING
        // §5, atomos-ci), and a laid sysroot costs no build of the product
        // (zfssysroot, ruling 2). Technique: the command lines said. Oracle:
        // the programs' own grammar.
        let root = std::path::Path::new("/w");
        let said = laying(root).said();
        assert!(
            said.ends_with("run --quiet --package atomos-manual-build -- sysroot lay"),
            "{said}"
        );
        let said = checking(root).said();
        assert!(
            said.ends_with("run --quiet --package atomos-sysroot-check"),
            "{said}"
        );
        let said = answering(root).said();
        assert!(
            said.ends_with("run --quiet --package atomos-sysroot-check -- components"),
            "{said}"
        );
    }
}
