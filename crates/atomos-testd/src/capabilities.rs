// SPDX-License-Identifier: Apache-2.0

//! What the daemon says of a unit's capabilities: every capability set of
//! its main process -- inheritable, permitted, effective, bounding and
//! ambient -- as the kernel keeps them in `/proc/<pid>/status` (proc(5)),
//! each the set the claim holds it to (capabilities(7)). Read here, not by a
//! claim's script through `awk`, which the image does not carry
//! (archreview-r26 R26-6).

use atomos_error::said;

use crate::answer::{Answer, PATIENCE, output_within};

/// The lines of `/proc/<pid>/status` that hold the capability sets, in the
/// order the kernel writes them.
const SETS: [&str; 5] = ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"];

/// The answer to `capabilities <unit> <held>`, or `None` where the claim is
/// of another kind.
pub(crate) fn about(kind: &str, fields: &[&str]) -> Option<Answer> {
    let ("capabilities", [unit, held]) = (kind, fields) else {
        return None;
    };
    let Ok(held) = u64::from_str_radix(held, 16) else {
        return Some(Answer::Failed(format!("{held:?} is no capability set")));
    };
    Some(answered(unit, held, main_process(unit)))
}

/// The answer for `unit`, whose main process systemd said `main`.
fn answered(unit: &str, held: u64, main: Result<Option<u32>, String>) -> Answer {
    match main {
        Ok(Some(pid)) => match std::fs::read_to_string(format!("/proc/{pid}/status")) {
            Ok(status) => judged(unit, held, &status),
            Err(error) => Answer::Failed(format!(
                "{unit}'s process {pid} cannot be read: {}",
                said(&error)
            )),
        },
        Ok(None) => Answer::Failed(format!("{unit} runs no process")),
        Err(why) => Answer::Failed(format!("{unit}'s main process cannot be read: {why}")),
    }
}

/// The main process of `unit` as systemd says it, `None` where it runs none.
fn main_process(unit: &str) -> Result<Option<u32>, String> {
    let ran = output_within(&["systemctl", "show", "-P", "MainPID", unit], PATIENCE)?;
    process(ran.worked, &ran.printed, &ran.said)
}

/// The process systemd's `MainPID` names, `None` for its `0`; what
/// `systemctl` `said` where it did not work.
fn process(worked: bool, printed: &str, said: &str) -> Result<Option<u32>, String> {
    if !worked {
        return Err(said.to_owned());
    }
    match printed.trim().parse::<u32>() {
        Ok(0) => Ok(None),
        Ok(pid) => Ok(Some(pid)),
        Err(_) => Err(format!(
            "systemd says {:?} of its main process",
            printed.trim()
        )),
    }
}

/// Whether every capability set `status` writes is `held`: the sets that
/// are not, each with what it holds, where one is not; a set the status
/// does not write fails too.
fn judged(unit: &str, held: u64, status: &str) -> Answer {
    let written = |name: &str| {
        status.lines().find_map(|line| {
            let value = line.strip_prefix(name)?.strip_prefix(':')?.trim();
            Some(u64::from_str_radix(value, 16).map_err(|_| value.to_owned()))
        })
    };
    let mut departures = Vec::new();
    for name in SETS {
        match written(name) {
            Some(Ok(value)) if value == held => {}
            Some(Ok(value)) => departures.push(format!("{name} {value:016x}")),
            Some(Err(value)) => departures.push(format!("{name} {value:?}")),
            None => departures.push(format!("no {name}")),
        }
    }
    let expected = format!("{held:016x} in every set");
    if departures.is_empty() {
        Answer::compared(
            true,
            format!("{unit} holds {expected}"),
            expected.clone(),
            expected,
        )
    } else {
        let found = departures.join(", ");
        Answer::compared(
            false,
            format!("{unit}'s process holds {found}"),
            expected,
            found,
        )
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::{about, answered, judged, process};
    use crate::answer::Answer;

    /// A status as proc(5) writes it: every set `set`, but where `other`
    /// names one, which holds its value.
    fn status(set: &str, other: Option<(&str, &str)>) -> String {
        let mut out = String::from("Name:\tchronyd\nState:\tS (sleeping)\n");
        for name in super::SETS {
            let value = other
                .filter(|(named, _)| *named == name)
                .map_or(set, |(_, value)| value);
            let _ = writeln!(out, "{name}:\t{value}");
        }
        out.push_str("NoNewPrivs:\t1\n");
        out
    }

    fn holds(answer: &Answer) -> bool {
        answer.word() == "ok"
    }

    #[test]
    fn every_set_held_passes_and_one_more_capability_in_one_set_fails_naming_it() {
        // Technique: equivalence partitioning over the sets of a status --
        // all as held, one with a capability more, one unreadable, one
        // missing. Oracle: proc(5), CAP_SYS_TIME is bit 25 (capabilities(7)).
        let steer = 1 << 25;
        assert!(holds(&judged(
            "steer",
            steer,
            &status("0000000002000000", None)
        )));
        assert!(holds(&judged("none", 0, &status("0000000000000000", None))));
        let more = judged(
            "steer",
            steer,
            &status("0000000002000000", Some(("CapBnd", "0000000002002000"))),
        );
        assert_eq!(more.word(), "failed");
        assert!(
            format!("{more:?}").contains("CapBnd 0000000002002000"),
            "{more:?}"
        );
        let unread = judged("x", 0, &status("0000000000000000", Some(("CapAmb", "zz"))));
        assert!(
            format!("{unread:?}").contains("CapAmb \\\"zz\\\""),
            "{unread:?}"
        );
        let missing = judged("x", 0, "Name:\tx\nCapInh:\t0000000000000000\n");
        assert_eq!(missing.word(), "failed");
        assert!(format!("{missing:?}").contains("no CapAmb"), "{missing:?}");
    }

    #[test]
    fn systemd_s_main_process_is_a_number_and_its_zero_no_process() {
        // Oracle: systemd.exec(5) -- MainPID is 0 where the unit runs none.
        assert_eq!(process(true, "4711\n", ""), Ok(Some(4711)));
        assert_eq!(process(true, "0\n", ""), Ok(None));
        assert_eq!(
            process(true, "[not set]\n", ""),
            Err("systemd says \"[not set]\" of its main process".to_owned())
        );
        assert_eq!(
            process(false, "", "Failed to connect to bus"),
            Err("Failed to connect to bus".to_owned())
        );
    }

    #[test]
    fn a_process_is_read_from_its_status_and_none_or_an_unread_one_fails() {
        // Technique: one of each way systemd answers. The test's own process
        // is read as a unit's would be: its sets, whatever they hold, are
        // judged and said.
        let own = answered("own", u64::MAX, Ok(Some(std::process::id())));
        // No process of a test inherits every capability there is.
        assert!(
            format!("{own:?}").contains("own's process holds CapInh "),
            "{own:?}"
        );
        let Answer::Failed(none) = answered("x.service", 0, Ok(None)) else {
            panic!("no process fails");
        };
        assert_eq!(none, "x.service runs no process");
        let Answer::Failed(gone) = answered("x.service", 0, Ok(Some(u32::MAX))) else {
            panic!("an unread process fails");
        };
        assert!(
            gone.starts_with("x.service's process 4294967295 cannot be read: "),
            "{gone}"
        );
        let Answer::Failed(unasked) = answered("x.service", 0, Err("no bus".to_owned())) else {
            panic!("an unread systemd fails");
        };
        assert_eq!(unasked, "x.service's main process cannot be read: no bus");
    }

    #[test]
    fn a_claim_of_another_kind_or_with_no_set_is_not_judged_as_one() {
        assert!(about("file-equals", &["a", "b"]).is_none());
        assert!(about("capabilities", &["a"]).is_none());
        let Some(Answer::Failed(why)) = about("capabilities", &["chrony.service", "-"]) else {
            panic!("a set that is no number fails");
        };
        assert_eq!(why, "\"-\" is no capability set");
        // A unit no systemd here runs: asked of it, whatever systemd there
        // is in the test's namespace says, it is no unit holding the set.
        let Some(Answer::Failed(why)) = about("capabilities", &["atomos-no-such.service", "0"])
        else {
            panic!("a unit that runs nothing fails");
        };
        assert!(why.starts_with("atomos-no-such.service"), "{why}");
    }
}
