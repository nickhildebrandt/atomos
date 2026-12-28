// SPDX-License-Identifier: Apache-2.0

//! How a machine's console says its test daemon ended: systemd's word that
//! the daemon's unit failed, or its clean end where no reboot the test
//! ordered explains it -- what ends a wait on the machine at once, never at
//! its patience (the flagship's breaking run of 2026-12-27, and QA's look
//! of 35acee83df, whose ordered reboots ended their waits). systemd's word
//! for how the daemon's run ended is said in what it means, the word and
//! the console's line beside it (docs/cli/standard.md, "Outcomes").

use atomos_catalogue::runtime::results::SERVICE_RESULTS;

use atomos_test_world::answer::Speaker;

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

/// Why the test's daemon ended, where it did, in all a machine `said` over
/// every boot: what systemd's word that its unit failed means, with its
/// line on the console, and the kernel's last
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
        let console = line(at);
        // The word between the quotes, read on its line alone: a line cut
        // short says no word, and only the console's line is said.
        let failed = match console
            .split_once(DAEMON_FAILED)
            .and_then(|(_, rest)| rest.strip_prefix('\''))
            .and_then(|rest| rest.split_once('\''))
        {
            Some((result, _)) => {
                format!("{}; the console: {console}", SERVICE_RESULTS.of(result))
            }
            None => format!("the console: {console}"),
        };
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
            let summed = super::report::summed_up(&said[boot..at], Speaker::Machine);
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
        let summed = "[   44.1] atomos-testd[1034]: TESTD summary 12 answered, 0 failed, 0 elsewhere, \
                      0 unbuilt, 0 unjudged\n";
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
            let line = format!(
                "{}; the console: {}",
                atomos_catalogue::runtime::results::SERVICE_RESULTS.of(result),
                line.trim()
            );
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
                    Some(line.as_str()),
                    "{said}"
                );
            }
        }
        // A line cut short before its closing quote says no word, and
        // nothing after it on the console is read as one: its line alone.
        let cut = "[  212.0] systemd[1]: atomos-testd.service: Failed with result 'exit-co";
        assert_eq!(
            super::daemon_ended(&format!("{booted}{cut}\n{summed}'x'\n"), &[]),
            Some(format!("the console: {cut}"))
        );
    }
}
