// SPDX-License-Identifier: Apache-2.0

//! The one step a machine that cannot start says, by place and by trial: a
//! golden for each (the coordinator's ruling on emergencywords,
//! 2026-12-28) -- PID 1's sentence and emergency mode's words, on a version
//! on trial and off it. On trial the sentence says first that the machine
//! goes back by itself, and when, in the time its place keeps; a person's
//! act only as what makes it sooner. Off trial, the boot menu's step.

use std::path::PathBuf;

use atomos_init::boot::{Again, Cause, NextStep, cannot_start};
use atomos_init::emergency::{Mode, again, runtime, said};

/// The golden of `case`.
fn golden(case: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("tests/golden/next-step/{case}.txt"))
}

/// PID 1's sentence where the root filesystem does not mount, `trial` or
/// not, a line.
fn pid_1(trial: bool) -> String {
    let next = NextStep::after(false, trial.then(Again::of_pid_1), Cause::Version);
    format!(
        "{}\n",
        cannot_start(
            "mounting the root filesystem",
            "No such device (os error 19)",
            &next
        )
    )
}

/// Emergency mode's words where a mount failed, on trial -- the trial
/// generator's 15 minutes, `RuntimeMaxUSec` as the manager answers it --
/// or not.
fn emergency(trial: bool) -> String {
    let units = ["Broken Mount".to_owned()];
    let on_trial = trial.then(|| again(runtime(900_000_000)));
    said(
        Mode::Emergency,
        "atomos-init: the version is 20261228T1200Z, as its image says\n",
        Ok(&units),
        on_trial.as_ref(),
        false,
    )
}

/// Verifies: REQ-BOOT-229, REQ-BOOT-181. Technique: partition -- each
/// place and each state of the trial. Oracle: the goldens, read by a
/// person: one sentence, one step, no time but the place's own.
#[test]
fn each_place_says_one_step_on_trial_and_off_it() {
    atomos_testkit::golden::held(golden("pid-1-on-trial"), pid_1(true));
    atomos_testkit::golden::held(golden("pid-1-off-trial"), pid_1(false));
    atomos_testkit::golden::held(golden("emergency-on-trial"), emergency(true));
    atomos_testkit::golden::held(golden("emergency-off-trial"), emergency(false));
}
