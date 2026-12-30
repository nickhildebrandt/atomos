// SPDX-License-Identifier: Apache-2.0

//! What a unit's processes were woken for over a span of the machine's own
//! time (`woken <unit> <seconds>` on the daemon's line, docs/boot/testd.md):
//! asked of the health watch on an idle router, so that its wakes are
//! counted where only the machine sees them (measurement 0373), as
//! measurement 0166 counted what wakes an idle router.
//!
//! Each count is read twice, the span apart, and said as the difference:
//! the context switches of every thread in the unit's control group --
//! a thread that sleeps and is woken switches out once, voluntarily
//! (`voluntary_ctxt_switches` of `/proc/<thread>/status`) -- the processor
//! time the group took (`usage_usec` of its `cpu.stat`), and the processes
//! the whole machine created (`processes` of `/proc/stat`). A thread that
//! ended within the span takes its switches with it, and one that began
//! brings all of its own: what the span holds is the threads there at its
//! end, less those there at its beginning.

use std::path::Path;
use std::time::Duration;

/// The control groups of the system's units, each a directory named as its
/// unit.
pub(crate) const UNITS: &str = "/sys/fs/cgroup/system.slice";

/// The kernel's process information.
pub(crate) const PROCESSES: &str = "/proc";

/// The longest span asked for: a day of the machine's own time.
const LONGEST: u64 = 86_400;

/// One reading of a unit's counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Counts {
    /// The machine's time since it booted, `/proc/uptime`, in hundredths of
    /// a second.
    pub(crate) uptime: u64,
    /// The threads' switches out to wait for something.
    pub(crate) voluntary: u64,
    /// The threads' switches out at the scheduler's word.
    pub(crate) involuntary: u64,
    /// The group's processor time, in microseconds.
    pub(crate) processor: u64,
    /// The processes the machine created since it booted.
    pub(crate) created: u64,
}

impl Counts {
    /// What happened from `before` to `self`, each count's difference.
    fn since(self, before: Self) -> Self {
        Self {
            uptime: self.uptime.saturating_sub(before.uptime),
            voluntary: self.voluntary.saturating_sub(before.voluntary),
            involuntary: self.involuntary.saturating_sub(before.involuntary),
            processor: self.processor.saturating_sub(before.processor),
            created: self.created.saturating_sub(before.created),
        }
    }
}

/// Whether `seconds` is a span the line may ask for: one second to a day.
pub(crate) fn span(seconds: &str) -> Option<u64> {
    seconds
        .parse()
        .ok()
        .filter(|seconds| (1..=LONGEST).contains(seconds))
}

/// Whether `unit` names a unit, never a path: no slash, no whitespace, not
/// `.` or `..`.
pub(crate) fn named(unit: &str) -> bool {
    !unit.is_empty()
        && !matches!(unit, "." | "..")
        && !unit.contains('/')
        && !unit.contains(char::is_whitespace)
}

/// The span waited out, the daemon's thread asleep for all of it.
#[expect(
    clippy::disallowed_methods,
    reason = "the span measured: the duration is the measurement itself, and no event ends it"
)]
pub(crate) fn paused(span: Duration) {
    std::thread::sleep(span);
}

/// `unit`'s counts under `units` and `processes` read, `pause` taken, and
/// read again: what happened in between, or why it cannot be said.
pub(crate) fn measured(
    units: &Path,
    processes: &Path,
    unit: &str,
    seconds: u64,
    pause: impl FnOnce(Duration),
) -> Result<Counts, String> {
    let group = units.join(unit);
    let before = read(&group, processes)?;
    pause(Duration::from_secs(seconds));
    let after = read(&group, processes)?;
    Ok(after.since(before))
}

/// The counts of the control group `group`, as `processes` says them.
fn read(group: &Path, processes: &Path) -> Result<Counts, String> {
    let threads = text(&group.join("cgroup.threads"))?;
    let mut counts = Counts {
        uptime: uptime(&text(&processes.join("uptime"))?)
            .ok_or_else(|| format!("{} says no time", processes.join("uptime").display()))?,
        processor: field(&text(&group.join("cpu.stat"))?, "usage_usec")
            .ok_or_else(|| format!("{} says no usage_usec", group.join("cpu.stat").display()))?,
        created: field(&text(&processes.join("stat"))?, "processes")
            .ok_or_else(|| format!("{} says no processes", processes.join("stat").display()))?,
        ..Counts::default()
    };
    for thread in threads.lines() {
        let status = processes.join(thread).join("status");
        let said = match std::fs::read_to_string(&status) {
            Ok(said) => said,
            // Gone between the list and its status: it takes its switches
            // with it, as one gone before the list does.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(format!(
                    "{}: {}",
                    status.display(),
                    atomos_error::said(&error)
                ));
            }
        };
        let switches = |name: &str| {
            field(&said, name).ok_or_else(|| format!("{} says no {name}", status.display()))
        };
        counts.voluntary += switches("voluntary_ctxt_switches:")?;
        counts.involuntary += switches("nonvoluntary_ctxt_switches:")?;
    }
    Ok(counts)
}

/// The file at `path`, or why not.
fn text(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path)
        .map_err(|error| format!("{}: {}", path.display(), atomos_error::said(&error)))
}

/// The number after `name` on the line of `said` that begins with it.
fn field(said: &str, name: &str) -> Option<u64> {
    said.lines().find_map(|line| {
        let mut words = line.split_whitespace();
        (words.next() == Some(name))
            .then(|| words.next()?.parse().ok())
            .flatten()
    })
}

/// `/proc/uptime`'s first field, in hundredths of a second: the long
/// run's legs read it too ([`crate::lived`]).
pub(crate) fn uptime(said: &str) -> Option<u64> {
    let (whole, hundredths) = said.split_whitespace().next()?.split_once('.')?;
    if hundredths.len() != 2 {
        return None;
    }
    whole
        .parse::<u64>()
        .ok()?
        .checked_mul(100)?
        .checked_add(hundredths.parse().ok()?)
}

/// The line that says `unit`'s counts, or why they could not be read.
pub(crate) fn said(unit: &str, measured: Result<Counts, String>) -> String {
    match measured {
        Ok(Counts {
            uptime,
            voluntary,
            involuntary,
            processor,
            created,
        }) => {
            format!("TESTD woken {unit} {uptime} {voluntary} {involuntary} {processor} {created}")
        }
        Err(why) => format!("TESTD woken failed\t{why}"),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::Duration;

    use super::{Counts, measured, named, said, span};

    /// A machine of the test's own: the unit `watch.service`'s group with
    /// `threads`, each thread's switches, the group's processor time, the
    /// machine's processes created and its uptime.
    fn machine(at: &Path, threads: &[(u32, u64, u64)], usage: u64, created: u64, uptime: &str) {
        let group = at.join("units/watch.service");
        std::fs::create_dir_all(&group).expect("a directory of the test's own");
        let mut listed = String::new();
        for (id, ..) in threads {
            listed.push_str(&id.to_string());
            listed.push('\n');
        }
        std::fs::write(group.join("cgroup.threads"), listed).expect("written");
        std::fs::write(
            group.join("cpu.stat"),
            format!("usage_usec {usage}\nuser_usec 1\nsystem_usec 2\n"),
        )
        .expect("written");
        for (id, voluntary, involuntary) in threads {
            let thread = at.join("proc").join(id.to_string());
            std::fs::create_dir_all(&thread).expect("a directory of the test's own");
            std::fs::write(
                thread.join("status"),
                format!(
                    "Name:\twatch\nvoluntary_ctxt_switches:\t{voluntary}\n\
                     nonvoluntary_ctxt_switches:\t{involuntary}\n"
                ),
            )
            .expect("written");
        }
        std::fs::write(
            at.join("proc/stat"),
            format!("cpu 1 2 3\nctxt 99\nprocesses {created}\n"),
        )
        .expect("written");
        std::fs::write(at.join("proc/uptime"), format!("{uptime} 12.00\n")).expect("written");
    }

    #[test]
    fn a_span_is_said_as_what_happened_in_it() {
        let at = tempfile::tempdir().expect("a directory of the test's own");
        machine(at.path(), &[(7, 10, 1), (8, 3, 0)], 5_000, 400, "100.25");
        let span = measured(
            &at.path().join("units"),
            &at.path().join("proc"),
            "watch.service",
            600,
            |pause| {
                assert_eq!(pause, Duration::from_secs(600));
                // Thread 8 ended, thread 9 began: the span holds 7's
                // switches since, and all of 9's.
                std::fs::remove_dir_all(at.path().join("proc/8")).expect("removed");
                machine(at.path(), &[(7, 17, 2), (9, 2, 1)], 5_900, 403, "700.30");
            },
        );
        assert_eq!(
            span,
            Ok(Counts {
                uptime: 60_005,
                voluntary: 6,
                involuntary: 2,
                processor: 900,
                created: 3,
            })
        );
        assert_eq!(
            said("watch.service", span),
            "TESTD woken watch.service 60005 6 2 900 3"
        );
    }

    #[test]
    fn a_thread_gone_from_the_list_to_its_status_is_left_out() {
        let at = tempfile::tempdir().expect("a directory of the test's own");
        machine(at.path(), &[(7, 10, 1)], 5_000, 400, "1.00");
        std::fs::write(
            at.path().join("units/watch.service/cgroup.threads"),
            "7\n8\n",
        )
        .expect("written");
        let span = measured(
            &at.path().join("units"),
            &at.path().join("proc"),
            "watch.service",
            1,
            |_| {},
        );
        assert_eq!(span, Ok(Counts::default()));
    }

    #[test]
    fn what_cannot_be_read_is_said_as_why() {
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let units = at.path().join("units");
        let processes = at.path().join("proc");
        let why = |unit: &str| said(unit, measured(&units, &processes, unit, 1, |_| {}));
        let unstarted = why("watch.service");
        assert!(
            unstarted.starts_with("TESTD woken failed\t") && unstarted.contains("cgroup.threads"),
            "{unstarted}"
        );
        machine(at.path(), &[(7, 10, 1)], 5_000, 400, "1.00");
        for (file, written, complaint) in [
            ("proc/uptime", "1.5 2.00\n", "says no time"),
            ("proc/uptime", "\n", "says no time"),
            ("proc/uptime", "soon.00 2.00\n", "says no time"),
            ("proc/stat", "ctxt 99\n", "says no processes"),
            (
                "units/watch.service/cpu.stat",
                "usage_usec many\n",
                "says no usage_usec",
            ),
            (
                "proc/7/status",
                "Name:\twatch\n",
                "says no voluntary_ctxt_switches:",
            ),
            (
                "proc/7/status",
                "voluntary_ctxt_switches:\t1\n",
                "says no nonvoluntary_ctxt_switches:",
            ),
        ] {
            machine(at.path(), &[(7, 10, 1)], 5_000, 400, "1.00");
            std::fs::write(at.path().join(file), written).expect("written");
            let unread = why("watch.service");
            assert!(unread.contains(complaint), "{file} {written:?}: {unread}");
        }
        machine(at.path(), &[(7, 10, 1)], 5_000, 400, "1.00");
        std::fs::remove_dir_all(at.path().join("proc/7")).expect("removed");
        std::fs::create_dir_all(at.path().join("proc/7/status")).expect("a directory");
        let unreadable = why("watch.service");
        assert!(
            unreadable.contains("proc/7/status: "),
            "a status that is no file: {unreadable}"
        );
    }

    /// The pause the daemon takes is the span asked for, and returns.
    #[test]
    fn a_pause_of_nought_returns() {
        super::paused(Duration::ZERO);
    }

    #[test]
    fn a_span_is_a_second_to_a_day_and_a_unit_no_path() {
        assert_eq!(span("1"), Some(1));
        assert_eq!(span("86400"), Some(86_400));
        for wrong in ["0", "86401", "-1", "ten", ""] {
            assert_eq!(span(wrong), None, "{wrong:?}");
        }
        assert!(named("atomos-node-health.service"));
        for wrong in ["", ".", "..", "a/b", "a b", "a\tb"] {
            assert!(!named(wrong), "{wrong:?}");
        }
    }
}
