// SPDX-License-Identifier: Apache-2.0

//! atomos's sysroot (`atomos-sysroot`, roadmap M24.8), laid before
//! anything reads it: by every run of the pipeline whose stages compile, or
//! whose generated bindings' job generates a binding of it again
//! ([`crate::plan::Plan::reads_the_sysroot`]), before its first job -- so
//! that no job's time holds a laying's build --, by `cargo xtask setup`, and
//! by a release build that compiles -- on every machine, with no step by
//! hand.
//!
//! The driver links nothing of the product, and no cryptography (§4): it
//! starts programs. First the check, `atomos-sysroot-check`, a program
//! that links the sysroot's own crate alone, so that a sysroot already laid
//! costs the compile of the two crates and a read of its files; only where
//! it is not its pins, the laying, `cargo xtask build sysroot`, the program
//! that links the build facility (`atomos-manual-build`), which lays it
//! from the facility's results, kept or built. A workspace that pins no
//! component has no sysroot, and nothing is started for it.
//!
//! A sysroot laid is said by the laying, in notes ("laying openzfs: there
//! is no sysroot at ...", "laid the sysroot at ..."): where the check ends
//! with its status for a sysroot not its pins and the laying follows, its
//! refusal is not said, as it is no error where laying it is what was asked
//! ([`laid`]).
//!
//! A run holds both to their deadlines, says them the same way, and keeps
//! what they took apart from its jobs' ([`held`]); `cargo xtask build binding`
//! holds them so too before it writes a binding of the sysroot's.

use std::ffi::OsStr;
use std::path::Path;
use std::time::{Duration, Instant};

use atomos_arguments::Command;
use atomos_output::Output;

use crate::process::{self, Exit, Program};
use crate::task::grammar::TASK_EXITS;

/// How long `atomos-sysroot-check` may take to answer: cargo's build of it
/// and of the crates it links where they are not yet built, then a read of
/// every file of the sysroot.
pub const CHECKED_WITHIN: Duration = Duration::from_mins(30);

/// The status `atomos-sysroot-check` ends with where the sysroot is not
/// its pins.
pub const NOT_ITS_PINS: Exit = Exit::Code(1);

/// How long the laying of the sysroot may take: cargo's build of the
/// program that links the build facility, then the facility's results laid,
/// kept or built -- about five minutes on a build VM with them kept
/// (2026-12-27), the rest for a component's build.
pub const LAYING_DEADLINE: Duration = Duration::from_mins(60);

/// The event a run's events keep the sysroot's holding with, before its
/// first job ([`Held::line`]).
pub const HELD: &str = "sysroot";

/// The sysroot held to its pins before a run's first job ([`held`]):
/// whether it is its pins at the end, whether it had to be laid, and what
/// the check and the laying took, on the clock and of the processor --
/// kept by the run as a line of its own, never a job's time, and so never
/// counted against stage 1's bound (roadmap M0.630).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Held {
    /// Whether the sysroot is its pins at the end.
    pub pins: bool,
    /// Whether it was found not its pins, and the laying started.
    pub laid: bool,
    /// The check's and the laying's time on the clock, together.
    pub clock: Duration,
    /// What they spent of the processor, with every process they waited
    /// for, as the kernel counted it when each was reaped.
    pub processor: Duration,
}

impl Held {
    /// The holding as a line of the run's events: `{"event":"sysroot",
    /// "laid":...,"clock":...,"processor":...}`, the times in seconds.
    ///
    /// # Errors
    ///
    /// What `atomos-json` answered, which a line of a word, a flag and two
    /// numbers never makes.
    pub fn line(&self) -> Result<String, atomos_json::Error> {
        /// The line.
        #[derive(serde::Serialize)]
        struct Line {
            event: &'static str,
            laid: bool,
            clock: f64,
            processor: f64,
        }
        atomos_json::to_string(&Line {
            event: HELD,
            laid: self.laid,
            clock: self.clock.as_secs_f64(),
            processor: self.processor.as_secs_f64(),
        })
    }

    /// What the run's times say of it, beside its jobs' and outside stage
    /// 1's bound.
    #[must_use]
    pub fn said(&self) -> String {
        format!(
            "the sysroot {} before the first job: {:.1} s of the processor in {:.1} s of the clock, \
             kept apart from the jobs' time and from stage 1's bound",
            if self.laid {
                "checked and laid"
            } else {
                "checked"
            },
            self.processor.as_secs_f64(),
            self.clock.as_secs_f64()
        )
    }
}

/// The sysroot held to its pins as a run holds it before its first job:
/// `checking` started, and `laying` where the check ended with
/// [`NOT_ITS_PINS`] -- any other failure, cargo's build of the check among
/// them, is no sysroot to lay --, each in a group of its own, what it says
/// kept in a file of its own and handed to `relay` once it ended -- the
/// run's output, which shows it as another program's lines --, but the
/// check's words where the laying follows them, as [`laid`] says it; and
/// each ended at its deadline -- `deadlines`, the check's and the
/// laying's -- so that a laying that hangs fails the run, said, before any
/// job, rather than hold it without end.
///
/// # Errors
///
/// [`crate::process::Error`]: a program that could not be started -- no
/// file could be made for what it says -- or waited for, whose words could
/// not be read back, that ran past its deadline and was ended (what it
/// said relayed first), or that the driver ended on a signal it noted.
pub fn held(
    checking: &Program,
    laying: &Program,
    deadlines: (Duration, Duration),
    relay: &dyn Fn(&[u8]),
) -> Result<Held, crate::process::Error> {
    use std::io::{Read as _, Seek as _};
    let began = Instant::now();
    let mut processor = Duration::ZERO;
    let mut ran = |program: &Program, within: Duration| {
        let mut log =
            tempfile::tempfile().map_err(crate::process::Error::unstarted(program.said()))?;
        let mut started = program.start(&log, None)?;
        let exit = started.finished(within, None);
        processor += started.processor().unwrap_or_default();
        // Read back from its start once the program has ended, so that what
        // it said is whole, an overrun's too, which is relayed at once.
        let mut said = Vec::new();
        log.rewind()
            .and_then(|()| log.read_to_end(&mut said))
            .map_err(crate::process::Error::unwaited(program.said()))?;
        if exit.is_err() {
            relay(&said);
        }
        exit.map(|exit| (exit, said))
    };
    let (checked, said) = ran(checking, deadlines.0)?;
    let lays = checked == NOT_ITS_PINS;
    if !lays {
        relay(&said);
    }
    let pins = checked.success()
        || (lays && {
            let (exit, said) = ran(laying, deadlines.1)?;
            relay(&said);
            exit.success()
        });
    Ok(Held {
        pins,
        laid: lays,
        clock: began.elapsed(),
        processor,
    })
}

/// `validate sysroot`: whether the sysroot is its pins, laying nothing;
/// attached beneath `validate`.
pub static VALIDATE_SYSROOT: Command = Command {
    description: "Says whether the sysroot the workspace's programs link against is every \
                  component's pin, by atomos-sysroot-check, a program that links the sysroot's \
                  own crate alone, and lays nothing: cargo xtask build sysroot lays it.",
    exits: TASK_EXITS,
    ..Command::named("sysroot", "Say whether the sysroot is its pins")
};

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
pub fn handed<S: AsRef<OsStr>>(root: &Path, arguments: &[S]) -> Program {
    Program::cargo()
        .args(["run", "--quiet", "--package", "atomos-manual-build", "--"])
        .args(arguments)
        .current_dir(root)
}

/// The program that says whether the sysroot of the workspace at `root` is
/// its pins, `atomos-sysroot-check`, built beside the crates it links: what
/// `cargo xtask validate sysroot` runs.
#[must_use]
pub fn checking(root: &Path) -> Program {
    Program::cargo()
        .args(["run", "--quiet", "--package", "atomos-sysroot-check"])
        .current_dir(root)
}

/// The program that lays the sysroot of the workspace at `root`.
#[must_use]
pub fn laying(root: &Path) -> Program {
    handed(root, &["build", "sysroot"])
}

/// Whether the sysroot is its pins, as `checking` finds it, or else --
/// unless `check`, which only looks -- once `laying` laid it, where the
/// check ended with [`NOT_ITS_PINS`]: any other failure, cargo's build of
/// the check among them, is no sysroot to lay. What the check said is
/// relayed, but where the laying follows: the laying says what it lays,
/// and why, in notes, and the check's refusal would be an error said of
/// what is being mended.
///
/// # Errors
///
/// A program could not be run, or the check did not answer within
/// [`CHECKED_WITHIN`].
pub fn laid(
    (checking, laying): (&Program, &Program),
    check: bool,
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
    Ok(lays && laying.run_in_place()?.success())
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
    use std::time::{Duration, Instant};

    use atomos_output::Output;
    use atomos_testkit::timeout::Timeout;

    use super::{HELD, Held, PINS, answering, checking, declared, held, laid, laying};
    use crate::process::{Error, Program};

    /// A stand-in of the check or the laying: `script` run by the shell.
    fn shell(script: &str) -> Program {
        Program::new("/bin/sh").args(["-c", script])
    }

    /// Verifies: REQ-CI-6186, REQ-CI-6192. Requirement: a run holds the
    /// sysroot to its pins before its first job, each program within its
    /// deadline, says a sysroot it lays by the laying alone, and keeps what
    /// that took apart from its jobs' (roadmap M0.630).
    /// Technique: state transition -- found its pins, laid, not to be
    /// laid, a check that fails otherwise, a check and a laying that run
    /// past their deadlines -- over stand-ins that count, spend the
    /// processor or hang. Oracle: what was started, the flags, the
    /// processor counted, what was relayed, and the deadline said.
    #[test]
    fn a_run_holds_the_sysroot_within_its_deadlines_and_keeps_its_time() {
        let directory = tempfile::tempdir().expect("a directory");
        // What the programs say, as the run's output is handed it.
        let relayed = std::cell::RefCell::new(Vec::new());
        let relay = |said: &[u8]| relayed.borrow_mut().extend_from_slice(said);
        let heard = || String::from_utf8(relayed.take()).expect("UTF-8");
        let marks = directory.path().join("marks");
        let marked = |mark: &str, status: u8| {
            shell(&format!(
                "i=0; while [ $i -lt 20000 ]; do i=$((i+1)); done; echo {mark} >> '{}'; \
                 echo {mark} said; echo {mark} warned >&2; exit {status}",
                marks.display()
            ))
        };
        let within = (Timeout::Start.duration(), Timeout::Start.duration());
        let asked = || std::fs::read_to_string(&marks).unwrap_or_default();
        // Its pins: checked alone, its time counted.
        let found = held(&marked("check", 0), &marked("lay", 0), within, &relay).expect("held");
        assert!(found.pins && !found.laid, "{found:?}");
        assert!(found.processor > Duration::ZERO, "{found:?}");
        assert!(found.clock > Duration::ZERO, "{found:?}");
        assert_eq!(asked(), "check\n");
        // What it said on either stream relayed whole, once it ended.
        assert_eq!(heard(), "check said\ncheck warned\n");
        // Not its pins: laid, both programs' time counted, said by the
        // laying alone (REQ-CI-6192).
        std::fs::remove_file(&marks).expect("removed");
        let laid = held(&marked("check", 1), &marked("lay", 0), within, &relay).expect("held");
        assert!(laid.pins && laid.laid, "{laid:?}");
        assert!(laid.processor > Duration::ZERO, "{laid:?}");
        assert_eq!(asked(), "check\nlay\n");
        assert_eq!(heard(), "lay said\nlay warned\n");
        // Not to be laid.
        std::fs::remove_file(&marks).expect("removed");
        let unlaid = held(&marked("check", 1), &marked("lay", 1), within, &relay).expect("held");
        assert!(!unlaid.pins && unlaid.laid, "{unlaid:?}");
        assert_eq!(heard(), "lay said\nlay warned\n");
        // The check failing otherwise: no sysroot to lay, the check's words
        // said.
        std::fs::remove_file(&marks).expect("removed");
        let failed = held(&marked("check", 2), &marked("lay", 0), within, &relay).expect("held");
        assert!(!failed.pins && !failed.laid, "{failed:?}");
        assert_eq!(asked(), "check\n");
        assert_eq!(heard(), "check said\ncheck warned\n");
        // A laying that hangs, and a check: ended at their deadlines, said,
        // never waited for without end. Each says its line and then hangs;
        // its deadline leaves it the time to say it -- a deadline of none
        // would end it before its shell had run a word, and what it said
        // would be nothing to relay.
        let (start, said_within) = (Timeout::Start.duration(), Duration::from_secs(2));
        for (checking, laying, deadlines, ended) in [
            (
                shell("echo checked; exit 1"),
                shell("echo laying; exec sleep 600"),
                (start, said_within),
                "laying\n",
            ),
            (
                shell("echo checking; exec sleep 600"),
                shell("exit 0"),
                (said_within, start),
                "checking\n",
            ),
        ] {
            let began = Instant::now();
            let error = held(&checking, &laying, deadlines, &relay).expect_err("overran");
            let said = atomos_error::said(&error);
            assert!(began.elapsed() < Timeout::Start.duration(), "{said}");
            assert!(matches!(error, Error::Overran { .. }), "{said}");
            assert!(said.contains("sleep 600"), "{said}");
            assert!(said.contains("ran past its deadline"), "{said}");
            // What the program ended said is relayed still; a check's
            // refusal the laying follows is not.
            assert_eq!(heard(), ended);
        }
    }

    /// Verifies: REQ-CI-6186. Requirement: the run keeps the sysroot's
    /// holding as a line of its own in its events and its times, outside
    /// stage 1's bound (roadmap M0.630). Technique: equivalence classes,
    /// checked and laid. Oracle: the line's form and the words said.
    #[test]
    fn the_sysroot_s_holding_is_kept_as_a_line_of_its_own() {
        let laid = Held {
            pins: true,
            laid: true,
            clock: Duration::from_millis(121_900),
            processor: Duration::from_millis(686_300),
        };
        assert_eq!(
            laid.line().expect("a line"),
            format!(r#"{{"event":"{HELD}","laid":true,"clock":121.9,"processor":686.3}}"#)
        );
        assert_eq!(
            laid.said(),
            "the sysroot checked and laid before the first job: 686.3 s of the processor in 121.9 s \
             of the clock, kept apart from the jobs' time and from stage 1's bound"
        );
        let checked = Held {
            laid: false,
            ..laid
        };
        assert!(
            checked
                .said()
                .starts_with("the sysroot checked before the first job: "),
            "{}",
            checked.said()
        );
        assert!(
            checked.line().expect("a line").contains(r#""laid":false"#),
            "{checked:?}"
        );
    }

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
            let answer = laid((checked, &laying), check, &output).expect("run");
            let case = format!("{} {check}", checked.said());
            assert_eq!(answer, whole, "{case}");
            assert_eq!(mark.exists(), lays, "{case}");
            assert_eq!(kept.status(), said, "{case}");
        }
        let failing = program("failing", "exit 1\n");
        assert_eq!(
            laid((&checking(1), &failing), false, &Output::kept(false).0).ok(),
            Some(false),
            "a laying that fails"
        );
        assert!(
            laid(
                (&Program::new("/nonexistent/check"), &laying),
                false,
                &Output::kept(false).0
            )
            .is_err()
        );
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
            said.ends_with("run --quiet --package atomos-manual-build -- build sysroot"),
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
