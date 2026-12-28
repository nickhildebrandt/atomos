// SPDX-License-Identifier: Apache-2.0

//! How a machine's console says its test daemon ended: systemd's word that
//! the daemon's unit failed, or its clean end where no reboot the test
//! ordered explains it -- what ends a wait on the machine at once, never at
//! its patience (the flagship's breaking run of 2026-12-27, and QA's look
//! of 35acee83df, whose ordered reboots ended their waits).

/// What systemd says on the console when the test's daemon ended other than
/// as it ends a run: killed, or failed. A dead daemon answers nothing more,
/// so a wait for it ends there, never at its patience (the flagship's
/// breaking run of 2026-12-27 waited 30 minutes for a daemon the kernel had
/// killed for memory).
const DAEMON_FAILED: &str = "atomos-testd.service: Failed with result ";

/// What Linux says first at each boot, on the console: where a boot's
/// own lines begin in what a machine said over several.
const BOOTED: &str = "] Linux version ";

/// What the kernel says of each process it kills for memory, the whole
/// machine's shortage (`Out of memory: Killed process`) or a group's
/// (`Memory cgroup out of memory: Killed process`).
const KILLED_FOR_MEMORY: &str = "of memory: Killed process ";

/// What systemd says when the test's daemon's unit ended cleanly: by its
/// exit 0, or by SIGTERM, which its unit counts as no failure
/// (`SuccessExitStatus=SIGTERM`, atomos-test-image's unit): a stop.
const DAEMON_DEACTIVATED: &str = "atomos-testd.service: Deactivated successfully.";

/// What the console shows of the daemon's summary: the line journald
/// forwards, the daemon's words after its own prefix
/// (`atomos-testd[1034]: TESTD summary ...`). The harness reads the
/// daemon's answers on its own line alone; here the summary only tells a
/// daemon's clean end after its round from one before it, among the
/// console's lines systemd writes.
const SUMMARY_ON_THE_CONSOLE: &str = ": TESTD summary ";

/// Whether the console shows its boot's daemon summed up its answers, on a
/// line said whole: a line the console cut is no summary. A console that
/// lost the summary costs at most a false red -- a clean end after the
/// round read as one before it -- never a false green: what the machine
/// answered is read on the daemon's line, never here. Reading the summary
/// on the daemon's line too is the next pin's, with testdpolls.
fn summed_on_the_console(said: &str) -> bool {
    let whole = &said[..said.rfind('\n').map_or(0, |end| end + 1)];
    whole
        .lines()
        .any(|line| line.contains(SUMMARY_ON_THE_CONSOLE))
}

/// Why the test's daemon ended, where it did, in all a machine `said` over
/// every boot: systemd's word that its unit failed, with the kernel's last
/// kill for memory before it, if any -- before a reboot as after it; or its
/// unit's clean end before its boot's daemon summed up its answers, outside
/// every span of `ordered` -- the console's offsets from an order the test
/// gave that the machine reboot or stop, to its end (the harness machine's
/// `Running::ordered`): a SIGTERM no order sent.
pub(super) fn daemon_ended(said: &str, ordered: &[(usize, Option<usize>)]) -> Option<String> {
    let line = |at: usize| {
        let start = said[..at].rfind('\n').map_or(0, |end| end + 1);
        let end = said[at..].find('\n').map_or(said.len(), |end| at + end);
        said[start..end].trim().to_owned()
    };
    if let Some(at) = said.rfind(DAEMON_FAILED) {
        let failed = line(at);
        return Some(match said[..at].rfind(KILLED_FOR_MEMORY) {
            Some(killed) => format!(
                "{failed}; the kernel's last kill for memory before it: {}",
                line(killed)
            ),
            None => failed,
        });
    }
    said.match_indices(DAEMON_DEACTIVATED)
        .map(|(at, _)| at)
        .find(|&at| {
            let boot = said[..at].rfind(BOOTED).unwrap_or(0);
            let summed = summed_on_the_console(&said[boot..at]);
            let stopped = ordered
                .iter()
                .any(|&(from, to)| from <= at && to.is_none_or(|to| at < to));
            !summed && !stopped
        })
        .map(|at| {
            format!(
                "{}, before it summed up its answers, and no reboot or stop the test ordered \
                 was under way",
                line(at)
            )
        })
}

#[cfg(test)]
mod tests {
    /// Requirement: an ordered stop of the daemon -- a reboot the test asked
    /// for -- ends no wait, and every way the daemon truly ends ends one at
    /// once, before a reboot and after it: a failure systemd says, and a
    /// clean end by a SIGTERM no order sent, before its boot's summary
    /// (the coordinator's ruling of 2026-12-27 on QA's nine reboot reds).
    /// Technique: decision table over recorded console texts. Oracle:
    /// systemd.service(5)'s results, as systemd says them on the console.
    #[test]
    fn an_ordered_reboot_passes_and_every_end_of_the_daemon_is_seen() {
        let booted = "[    0.000000] Linux version 6.12.122+deb13-amd64\n";
        let summed = "[   44.1] atomos-testd[1034]: TESTD summary 12 12 0\n";
        let rebooting = "[  211.8] atomos-testd[1034]: TESTD rebooting\n";
        let stopped = "[  211.9] systemd[1]: atomos-testd.service: Deactivated successfully.\n";
        let ended = "[  211.9] systemd[1]: atomos-testd.service: Deactivated successfully.";
        let failed = |result: &str| {
            format!("[  212.0] systemd[1]: atomos-testd.service: Failed with result '{result}'.\n")
        };
        // An ordered reboot: its stop lies in the order's span, and the
        // daemon of the next boot answers again.
        let before = format!("{booted}{summed}{rebooting}");
        let rebooted = format!("{before}{stopped}{booted}");
        let ordered = [(before.len() - rebooting.len(), Some(rebooted.len()))];
        assert_eq!(super::daemon_ended(&rebooted, &ordered), None);
        assert_eq!(
            super::daemon_ended(&format!("{rebooted}{summed}"), &ordered),
            None
        );
        // A SIGTERM no order sent, before the boot's summary: seen, in the
        // first boot and after an ordered reboot; after the summary, a
        // daemon that had no line to serve ended as it does.
        let stray = format!("{booted}{stopped}");
        assert_eq!(
            super::daemon_ended(&stray, &[]).as_deref(),
            Some(format!(
                "{ended}, before it summed up its answers, and no reboot or stop the test \
                 ordered was under way"
            ))
            .as_deref()
        );
        assert!(super::daemon_ended(&format!("{rebooted}{stopped}"), &ordered).is_some());
        assert_eq!(
            super::daemon_ended(&format!("{booted}{summed}{stopped}"), &[]),
            None
        );
        // Each failure systemd says ends the wait: in the first boot, after
        // a reboot, and before a reboot, whose daemon's failure is seen
        // still -- an order that came after it explains none of it.
        for result in ["oom-kill", "signal", "core-dump", "exit-code", "timeout"] {
            let line = failed(result);
            let line = line.trim();
            for (said, ordered) in [
                (format!("{booted}{}", failed(result)), Vec::new()),
                (format!("{rebooted}{}", failed(result)), ordered.to_vec()),
                (
                    format!("{booted}{}{rebooting}{booted}", failed(result)),
                    vec![(0, None)],
                ),
            ] {
                assert_eq!(
                    super::daemon_ended(&said, &ordered).as_deref(),
                    Some(line),
                    "{said}"
                );
            }
        }
    }
}
