// SPDX-License-Identifier: Apache-2.0

//! `run-watched <unit> <microseconds>` (docs/boot/testd.md): the run of the
//! service `unit` was started watched by systemd's watchdog with
//! `microseconds` -- the unit's `WatchdogSec=` as systemd handed it to the
//! run's main process in `WATCHDOG_USEC` (`sd_watchdog_enabled(3)`), the
//! time systemd fixes for a run as it starts it.
//!
//! Asked of the run, and not of `systemctl show --property=WatchdogUSec`,
//! which says the time in force at the moment it is asked: a service that
//! rests tells systemd a time of nought (`atomos_journal::notify::Watch`),
//! and the property says `0` until it is watched again, while the unit's
//! time stands for its run all the same. What systemd handed the main
//! process is read from `/proc/<MainPID>/environ`, which root reads of any
//! process.

use std::path::Path;
use std::time::Duration;

use crate::answer::{Answer, output_within};

/// The kind of the claim it answers.
pub(crate) const KIND: &str = "run-watched";

/// The command that says a unit's main process, the unit's name after it.
const SHOWING: &[&str] = &["systemctl", "show", "--value", "--property=MainPID", "--"];

/// Where the kernel shows its processes.
const PROCESSES: &str = "/proc";

/// How long systemd is given to say the main process: it answers at once.
const PATIENCE: Duration = Duration::from_secs(30);

/// The variable systemd hands a watched run its time in.
const VARIABLE: &[u8] = b"WATCHDOG_USEC=";

/// `run-watched` asked with `fields`: none where they are not a unit and a
/// number of microseconds.
pub(crate) fn about(kind: &str, fields: &[&str]) -> Option<Answer> {
    match (kind, fields) {
        (KIND, [unit, micros]) => Some(watched(SHOWING, Path::new(PROCESSES), unit, micros)),
        _ => None,
    }
}

/// Whether the run of `unit` -- its main process, as `showing` with the
/// unit's name after it says it, read under `processes` -- was handed
/// `micros`: refused, nothing asked, where the unit is no service's name or
/// `micros` no number.
fn watched(showing: &[&str], processes: &Path, unit: &str, micros: &str) -> Answer {
    let named = unit.ends_with(".service")
        && unit != ".service"
        && !unit.starts_with(['.', '-'])
        && !unit.contains(['/', '\0']);
    if !named {
        return Answer::Failed(format!("`{unit}` is no service's unit"));
    }
    let Ok(micros) = micros.parse::<u64>() else {
        return Answer::Failed(format!("`{micros}` is no number of microseconds"));
    };
    let asked: Vec<&str> = showing.iter().copied().chain([unit]).collect();
    let shown = match output_within(&asked, PATIENCE) {
        Ok(ran) if ran.worked => ran.printed,
        Ok(ran) => return Answer::Failed(format!("{}: {}", asked.join(" "), ran.said.trim())),
        Err(why) => return Answer::Failed(format!("{}: {why}", asked.join(" "))),
    };
    let pid = match shown.trim().parse::<u32>() {
        Ok(0) => {
            return Answer::Failed(format!("{unit} has no main process: it is not running"));
        }
        Ok(pid) => pid,
        Err(_) => {
            return Answer::Failed(format!(
                "systemd says {:?} of {unit}'s main process, which is no process",
                shown.trim()
            ));
        }
    };
    let file = processes.join(pid.to_string()).join("environ");
    match std::fs::read(&file) {
        Ok(environment) => judged(unit, &environment, micros),
        Err(why) => Answer::Failed(format!(
            "{unit}'s main process's environment was not read from {}: {why}",
            file.display()
        )),
    }
}

/// Whether `environment` -- a process's, as `/proc/<pid>/environ` holds it,
/// each variable ended by a nul -- was handed `micros` as its watchdog's
/// time, as the run of `unit`: compared, the value found said, or none.
fn judged(unit: &str, environment: &[u8], micros: u64) -> Answer {
    let found = environment
        .split(|byte| *byte == 0)
        .find_map(|variable| variable.strip_prefix(VARIABLE))
        .map(|value| String::from_utf8_lossy(value).into_owned());
    let expected = micros.to_string();
    match found {
        Some(found) => Answer::compared(
            found == expected,
            format!("{unit}'s run was started watched with {found} microseconds"),
            expected,
            found,
        ),
        None => Answer::compared(
            false,
            format!("{unit}'s run was started unwatched: systemd handed it no WATCHDOG_USEC"),
            expected,
            "none".to_owned(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::path::Path;
    use std::process::Stdio;

    use super::{KIND, about, judged, watched};
    use crate::answer::Answer;

    /// A stand-in for systemd that says `pid` is the unit's main process.
    fn showing(pid: &str) -> [String; 2] {
        ["printf".to_owned(), format!("{pid}\n")]
    }

    /// Verifies: REQ-OBSERVE-392. Technique: partition. Oracle:
    /// specification, `sd_watchdog_enabled(3)`.
    ///
    /// A run handed the time asked holds; one handed another, and one
    /// handed none, fail with what was found; a variable that only ends
    /// with the name is not it.
    #[test]
    fn a_run_is_judged_by_the_time_systemd_handed_it() {
        let handed = b"PATH=/usr/bin\0WATCHDOG_PID=41\0WATCHDOG_USEC=10000000\0";
        let answer = judged("atomos-desktop.service", handed, 10_000_000);
        assert!(answer.holds(), "{answer:?}");
        assert_eq!(answer.values(), Some(("10000000", "10000000")));
        let answer = judged("atomos-desktop.service", handed, 20_000_000);
        assert!(answer.fails(), "{answer:?}");
        assert_eq!(
            answer.detail(),
            "atomos-desktop.service's run was started watched with 10000000 microseconds"
        );
        let unwatched = b"PATH=/usr/bin\0NOT_WATCHDOG_USEC=10000000\0";
        let answer = judged("atomos-desktop.service", unwatched, 10_000_000);
        assert_eq!(answer.values(), Some(("10000000", "none")));
        assert_eq!(
            answer.detail(),
            "atomos-desktop.service's run was started unwatched: systemd handed it no \
             WATCHDOG_USEC"
        );
    }

    /// Verifies: REQ-OBSERVE-392. Technique: scenario. Oracle:
    /// observation, proc(5).
    ///
    /// The run's main process read as the daemon reads it: a child of the
    /// test's, started with the variable, is the main process a stand-in
    /// for systemd names.
    #[test]
    fn the_main_process_s_environment_is_read_from_the_kernel() {
        let mut child = atomos_testkit::run::command("cat")
            .env("WATCHDOG_USEC", "10000000")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .expect("a process the test holds");
        let shown = showing(&child.id().to_string());
        let shown = [shown[0].as_str(), shown[1].as_str()];
        let answer = watched(
            &shown,
            Path::new("/proc"),
            "atomos-kiosk.service",
            "10000000",
        );
        // Its end, whatever the answer: its input closed.
        child
            .stdin
            .take()
            .expect("its input")
            .write_all(b"")
            .expect("written");
        child.wait().expect("reaped");
        assert!(answer.holds(), "{answer:?}");
    }

    /// Verifies: REQ-OBSERVE-392. Technique: error guessing. Oracle:
    /// specification.
    ///
    /// What cannot be asked is said, nothing read: a name that is no
    /// service's, a time that is no number, a unit with no main process, a
    /// main process systemd says no number of, one whose environment is
    /// not there, and a systemd that fails.
    #[test]
    fn what_cannot_be_asked_is_said() {
        let none = Path::new("/nonexistent");
        let zero = showing("0");
        let zero = [zero[0].as_str(), zero[1].as_str()];
        for (unit, micros, why) in [
            ("../x.service", "1", "`../x.service` is no service's unit"),
            (".service", "1", "`.service` is no service's unit"),
            ("a.socket", "1", "`a.socket` is no service's unit"),
            ("a.service", "soon", "`soon` is no number of microseconds"),
            (
                "a.service",
                "1",
                "a.service has no main process: it is not running",
            ),
        ] {
            assert_eq!(
                watched(&zero, none, unit, micros),
                Answer::Failed(why.to_owned())
            );
        }
        let word = showing("[not set]");
        let word = [word[0].as_str(), word[1].as_str()];
        assert_eq!(
            watched(&word, none, "a.service", "1"),
            Answer::Failed(
                "systemd says \"[not set]\" of a.service's main process, which is no process"
                    .to_owned()
            )
        );
        let gone = showing("41");
        let gone = [gone[0].as_str(), gone[1].as_str()];
        let unread = watched(&gone, none, "a.service", "1");
        assert!(
            matches!(&unread, Answer::Failed(why) if why.starts_with(
                "a.service's main process's environment was not read from \
                 /nonexistent/41/environ: "
            )),
            "{unread:?}"
        );
        let failing = watched(&["false"], none, "a.service", "1");
        assert!(
            matches!(&failing, Answer::Failed(why) if why.starts_with("false a.service: ")),
            "{failing:?}"
        );
        // A systemctl that cannot be started at all.
        let unstarted = watched(&["/nonexistent/systemctl"], none, "a.service", "1");
        assert!(
            matches!(&unstarted, Answer::Failed(why)
                if why.starts_with("/nonexistent/systemctl a.service: ")),
            "{unstarted:?}"
        );
        assert_eq!(about(KIND, &["a.service"]), None);
        assert_eq!(about("memory-peak", &["a.service", "1"]), None);
        assert!(about(KIND, &["a.service", "soon"]).is_some_and(|answer| answer.fails()));
    }
}
