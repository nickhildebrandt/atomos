// SPDX-License-Identifier: Apache-2.0

//! The machine's early bound of tasks, read once as the daemon starts and
//! before any claim of its own reloads systemd ([`atomos_test_world::early`],
//! roadmap M4.231): no claim could read it later. A reload makes every
//! unit's bound anew at the next start beside it (src/core/cgroup.c:5245,
//! :5323 and :3445-3465, systemd v257.13), and the round's claims reload
//! systemd from their first drop-in on. What it read is said on a line of its
//! own, never a claim's answer: a QEMU test holds it.

use std::path::Path;
use std::time::Duration;

use atomos_test_world::early::{Early, EarlyTasks};

/// How long systemd is given to say what it knows: it answers at once.
const SHOWING: Duration = Duration::from_secs(10);

/// The journal's unit: made before `systemd-sysctl` runs.
const JOURNAL: &str = "systemd-journald.service";

/// The unit that sets the kernel's variables from the files.
const SYSCTL: &str = "systemd-sysctl.service";

/// Where the kernel's groups are, `/sys/fs/cgroup`.
pub(crate) const GROUPS: &str = "/sys/fs/cgroup";

/// What `systemctl` printed for the arguments, or why it did not answer.
pub(crate) type Systemctl<'a> = &'a dyn Fn(&[&str]) -> Result<String, String>;

/// The machine's own `systemctl`, as the daemon runs every command.
pub(crate) fn on_the_machine(arguments: &[&str]) -> Result<String, String> {
    let argv: Vec<&str> = std::iter::once("systemctl")
        .chain(arguments.iter().copied())
        .collect();
    let ran = crate::answer::output_within(&argv, SHOWING)?;
    if ran.worked {
        Ok(ran.printed)
    } else {
        Err(format!(
            "{}: {}: {}",
            argv.join(" "),
            ran.status(),
            ran.complained().trim()
        ))
    }
}

/// The line the daemon says as it starts: what it read, or that it could
/// not, and why.
pub(crate) fn said(systemctl: Systemctl<'_>, groups: &Path) -> String {
    match read(systemctl, groups) {
        Ok(tasks) => Early::Tasks(tasks),
        Err(why) => Early::Unread(why),
    }
    .written()
}

/// What `systemctl` and the journal's group under `groups` say of the
/// early bound, or why they did not.
fn read(systemctl: Systemctl<'_>, groups: &Path) -> Result<EarlyTasks, String> {
    let shown = |property: &str, unit: Option<&str>| -> Result<String, String> {
        let property = format!("--property={property}");
        let mut arguments = vec!["show", "--value", property.as_str()];
        arguments.extend(unit);
        systemctl(&arguments).map(|printed| printed.trim().to_owned())
    };
    let microseconds = |property: &str, unit: Option<&str>| -> Result<u64, String> {
        let said = shown(property, unit)?;
        said.parse()
            .map_err(|_| format!("systemd said its {property} as {said:?}"))
    };
    let began = microseconds("InactiveExitTimestampMonotonic", Some(JOURNAL))?;
    let sysctl = microseconds("ExecMainStartTimestampMonotonic", Some(SYSCTL))?;
    let loaded = microseconds("UnitsLoadTimestampMonotonic", None)?;
    let default = shown("DefaultTasksMax", None)?;
    let group = shown("ControlGroup", Some(JOURNAL))?;
    let bound = groups.join(group.trim_start_matches('/')).join("pids.max");
    let journal = std::fs::read_to_string(&bound)
        .map_err(|why| format!("{}: {why}", bound.display()))?
        .trim()
        .to_owned();
    Ok(EarlyTasks {
        journal,
        default,
        began,
        sysctl,
        loaded,
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_test_world::early::{Early, EarlyTasks};

    use super::said;

    /// A manager that says `figures` -- when the journal began, when
    /// `systemd-sysctl` started, when units were last loaded, the default,
    /// the journal's group -- for the one question each answers, and fails
    /// any other.
    fn manager(figures: [&str; 5]) -> impl Fn(&[&str]) -> Result<String, String> {
        let [began, sysctl, loaded, default, group] = figures.map(str::to_owned);
        move |arguments: &[&str]| match arguments {
            [
                "show",
                "--value",
                "--property=InactiveExitTimestampMonotonic",
                super::JOURNAL,
            ] => Ok(format!("{began}\n")),
            [
                "show",
                "--value",
                "--property=ExecMainStartTimestampMonotonic",
                super::SYSCTL,
            ] => Ok(format!("{sysctl}\n")),
            ["show", "--value", "--property=UnitsLoadTimestampMonotonic"] => {
                Ok(format!("{loaded}\n"))
            }
            ["show", "--value", "--property=DefaultTasksMax"] => Ok(format!("{default}\n")),
            ["show", "--value", "--property=ControlGroup", super::JOURNAL] => {
                Ok(format!("{group}\n"))
            }
            other => Err(format!("asked {other:?}")),
        }
    }

    /// `groups` with the journal's group's `pids.max` holding `bound`.
    fn bounded(groups: &Path, bound: &str) {
        let group = groups.join("system.slice/systemd-journald.service");
        std::fs::create_dir_all(&group).expect("the journal's group");
        std::fs::write(group.join("pids.max"), format!("{bound}\n")).expect("its bound");
    }

    const HELD: [&str; 5] = [
        "6810998",
        "8202275",
        "0",
        "9441",
        "/system.slice/systemd-journald.service",
    ];

    /// Verifies: REQ-BOOT-213. Technique: partition, fault-injection.
    /// Oracle: specification, systemd v257.13's `systemctl show`.
    #[test]
    fn the_early_bound_is_read_as_systemd_and_the_kernel_say_it_or_why_not() {
        let groups = tempfile::tempdir().expect("a directory");
        bounded(groups.path(), "9441");
        let line = said(&manager(HELD), groups.path());
        assert_eq!(
            Early::read(&line),
            Some(Early::Tasks(EarlyTasks {
                journal: "9441".to_owned(),
                default: "9441".to_owned(),
                began: 6_810_998,
                sysctl: 8_202_275,
                loaded: 0,
            })),
            "{line}"
        );
        // Each failure the reading distinguishes, said and never a reading.
        for (at, moved, why) in [
            (
                0,
                "[not set]",
                "systemd said its InactiveExitTimestampMonotonic as \"[not set]\"",
            ),
            (
                1,
                "",
                "systemd said its ExecMainStartTimestampMonotonic as \"\"",
            ),
            (
                2,
                "x",
                "systemd said its UnitsLoadTimestampMonotonic as \"x\"",
            ),
            (4, "/system.slice/gone.service", "gone.service/pids.max: "),
        ] {
            let mut figures = HELD;
            figures[at] = moved;
            let line = said(&manager(figures), groups.path());
            assert!(line.starts_with("TESTD early-tasks unread\t"), "{line}");
            assert!(
                matches!(Early::read(&line), Some(Early::Unread(read)) if read.contains(why)),
                "{line}"
            );
        }
        let refused = |_: &[&str]| -> Result<String, String> { Err("no bus".to_owned()) };
        assert_eq!(
            said(&refused, groups.path()),
            "TESTD early-tasks unread\tno bus"
        );
    }

    /// Verifies: REQ-BOOT-213. Technique: fault-injection. Oracle:
    /// specification.
    #[test]
    fn on_the_machine_systemctl_says_what_it_printed_or_why_it_failed() {
        // The machine's own `systemctl`, which answers its version without a
        // manager to ask, and refuses an option it has not: the command, how
        // it ended, and its complaint.
        let version = super::on_the_machine(&["--version"]).expect("its version");
        assert!(version.starts_with("systemd "), "{version}");
        let why = super::on_the_machine(&["--no-such-option-of-systemctl"]).expect_err("refused");
        assert!(
            why.starts_with("systemctl --no-such-option-of-systemctl: "),
            "{why}"
        );
    }
}
