// SPDX-License-Identifier: Apache-2.0

//! How a machine's console says its test daemon ended: systemd's word that
//! the daemon's unit failed, or its clean end where no reboot the test
//! ordered explains it -- what ends a wait on the machine at once, never at
//! its patience (the flagship's breaking run of 2026-12-27, and QA's look
//! of 35acee83df, whose ordered reboots ended their waits). systemd's word
//! for how the daemon's run ended is said in what it means, the word and
//! the console's line beside it (docs/cli/standard.md, "Outcomes"). The
//! console carries systemd's and the kernel's words alone here; whether the
//! daemon had summed up its answers is read on its transcript, where no
//! other writer's words can cut it (roadmap M0.648).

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

/// The test daemon's unit, which systemd names on the console in each boot
/// it starts in -- as it starts it, as it started it, as it ends -- and in
/// no other: what tells a boot the daemon ran in from one that ended before
/// it started, the stand-in for atomos Setup's, say, which starts the
/// machine again in `sysinit.target`.
const DAEMON_UNIT: &str = "atomos-testd.service";

/// What systemd says when the test's daemon's unit ended cleanly: by its
/// exit 0, or by SIGTERM, which systemd counts as a clean end of a unit
/// that is no oneshot (systemd.service(5); its unit serves, `Type=exec`,
/// atomos-test-image's): a stop.
const DAEMON_DEACTIVATED: &str = "atomos-testd.service: Deactivated successfully.";

/// Whether the daemon said its summary in the `start`th of its starts
/// (counted from 0) on its transcript, `starts` -- each start's lines, as
/// the transcript parts them
/// ([`atomos_test_world::transcript::Transcript::starts`]). A daemon serves
/// its line until it is stopped (docs/boot/testd.md, "Asked on its line"),
/// so its clean end after its summary is a stop it had no say in; before
/// it, an end no answer of its can be waited for past.
fn summed_on_its_transcript(starts: &[String], start: usize) -> bool {
    starts
        .get(start)
        .is_some_and(|said| super::report::summed_up(said, Speaker::Machine))
}

/// Which of the daemon's starts on its transcript, counted from 0, is the
/// one of the console's boot that `at` lies in, in what the console `said`:
/// as many as the boots before it that systemd named the daemon's unit in.
/// The daemon numbers its records from 1 at each of its starts, one a boot
/// it runs in, so its starts there are the console's boots it ran in, in
/// order; a boot it never ran in says nothing on its transcript.
fn daemon_start(said: &str, at: usize) -> usize {
    let begun = said[..at].rfind(BOOTED).unwrap_or(0);
    said[..begun]
        .split(BOOTED)
        .filter(|boot| boot.contains(DAEMON_UNIT))
        .count()
}

/// Why the test's daemon ended, where it did, in all a machine `said` on
/// its console over every boot: what systemd's word that its unit failed
/// means, with its line on the console, and the kernel's last kill for
/// memory before it, if any -- before a reboot as after it; or its unit's
/// clean end before that boot's daemon summed up its answers on its
/// transcript, outside every span of `ordered` -- the console's offsets
/// from an order the test gave that the machine reboot or stop, to its end
/// (the harness machine's `Running::ordered`): a SIGTERM no order sent.
/// `daemon` reads each start's lines on the daemon's transcript, asked only
/// where the console shows such a clean end. A transcript that cannot be
/// read leaves unknown whether the daemon summed up: the first such clean
/// end is said with why, never as an end before the summary.
pub(super) fn daemon_ended(
    said: &str,
    ordered: &[(usize, Option<usize>)],
    daemon: impl FnOnce() -> Result<Vec<String>, String>,
) -> Option<String> {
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
    let mut unordered = said
        .match_indices(DAEMON_DEACTIVATED)
        .map(|(at, _)| at)
        .filter(|&at| {
            !ordered
                .iter()
                .any(|&(from, to)| from <= at && to.is_none_or(|to| at < to))
        })
        .peekable();
    unordered.peek()?;
    let starts = match daemon() {
        Ok(starts) => starts,
        Err(why) => {
            return unordered.next().map(|at| {
                format!(
                    "{}, and no reboot or stop the test ordered was under way; whether it had \
                     summed up its answers is unknown, as its transcript could not be read: {why}",
                    line(at)
                )
            });
        }
    };
    unordered
        .find(|&at| !summed_on_its_transcript(&starts, daemon_start(said, at)))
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
    /// What the daemon said on its transcript, a start for each of
    /// `summed`, each summed up where it says so.
    fn starts(summed: &[bool]) -> Vec<String> {
        summed
            .iter()
            .map(|&summed| {
                let mut said =
                    String::from("TESTD round 1\nTESTD ok system:hostname/live [hostname:4]\n");
                if summed {
                    said.push_str(
                        "TESTD summary 12 answered, 0 failed, 0 elsewhere, 0 unbuilt, 0 unjudged\n",
                    );
                }
                said
            })
            .collect()
    }

    /// The transcript of a failure's, or of an end an order explains:
    /// never asked.
    fn unasked() -> Result<Vec<String>, String> {
        panic!("the transcript is asked only for a clean end no order explains")
    }

    /// Requirement: an ordered stop of the daemon -- a reboot the test asked
    /// for -- ends no wait, and every way the daemon truly ends ends one at
    /// once, before a reboot and after it: a failure systemd says, and a
    /// clean end by a SIGTERM no order sent, before its start's summary on
    /// its transcript (the coordinator's ruling of 2026-12-27 on QA's nine
    /// reboot reds). Technique: decision table over recorded console texts
    /// and transcripts. Oracle: systemd.service(5)'s results, as systemd
    /// says them on the console.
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
        assert_eq!(super::daemon_ended(&rebooted, &ordered, unasked), None);
        assert_eq!(
            super::daemon_ended(&format!("{rebooted}{summed}"), &ordered, unasked),
            None
        );
        // A SIGTERM no order sent, before the start's summary: seen, in the
        // first boot and after an ordered reboot; after the summary, a
        // daemon that had no line to serve ended as it does.
        let stray = format!("{booted}{stopped}");
        assert_eq!(
            super::daemon_ended(&stray, &[], || Ok(starts(&[false]))).as_deref(),
            Some(format!(
                "{ended}, before it summed up its answers, and no reboot or stop the test \
                 ordered was under way"
            ))
            .as_deref()
        );
        assert!(
            super::daemon_ended(&format!("{rebooted}{stopped}"), &ordered, || {
                Ok(starts(&[true, false]))
            })
            .is_some()
        );
        assert_eq!(
            super::daemon_ended(&format!("{rebooted}{stopped}"), &ordered, || {
                Ok(starts(&[true, true]))
            }),
            None
        );
        assert_eq!(
            super::daemon_ended(&format!("{booted}{summed}{stopped}"), &[], || {
                Ok(starts(&[true]))
            }),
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
                    super::daemon_ended(&said, &ordered, unasked).as_deref(),
                    Some(line.as_str()),
                    "{said}"
                );
            }
        }
        // A line cut short before its closing quote says no word, and
        // nothing after it on the console is read as one: its line alone.
        let cut = "[  212.0] systemd[1]: atomos-testd.service: Failed with result 'exit-co";
        assert_eq!(
            super::daemon_ended(&format!("{booted}{cut}\n{summed}'x'\n"), &[], unasked),
            Some(format!("the console: {cut}"))
        );
    }

    /// Requirement: whether the daemon summed up before its clean end is
    /// read on its transcript alone, start by start: a kernel line the
    /// console put into the summary changes nothing, a summary the console
    /// shows and the transcript does not is none, and a transcript that
    /// cannot be read is said so, never taken for a missing summary (roadmap
    /// M0.648). Technique: decision table over the console's summary --
    /// whole, cut by the kernel's line, absent -- and the transcript's --
    /// said, not said, unreadable -- with a boot the daemon never ran in
    /// between. Oracle: the daemon's own records.
    #[test]
    fn the_daemon_s_summary_is_read_on_its_transcript_and_never_on_the_console() {
        let booted = "[    0.000000] Linux version 6.12.122+deb13-amd64\n";
        let started = "[    3.2] systemd[1]: Started atomos-testd.service - atomos test daemon.\n";
        let stopped = "[  211.9] systemd[1]: atomos-testd.service: Deactivated successfully.\n";
        let ended = "[  211.9] systemd[1]: atomos-testd.service: Deactivated successfully.";
        // The summary the kernel cut on the console (QA, 2026-12-29), and
        // the transcript's whole: no end before the summary.
        let cut = "[   44.1] atomos-testd[1034]: TESTD summ[   44.2] clocksource: Long readout \
                   interval\nary 12 answered, 0 failed, 0 elsewhere, 0 unbuilt, 0 unjudged\n";
        assert_eq!(
            super::daemon_ended(&format!("{booted}{started}{cut}{stopped}"), &[], || {
                Ok(starts(&[true]))
            }),
            None
        );
        // A summary the console shows and the transcript does not: none.
        let whole = "[   44.1] atomos-testd[1034]: TESTD summary 12 answered, 0 failed\n";
        assert!(
            super::daemon_ended(&format!("{booted}{started}{whole}{stopped}"), &[], || {
                Ok(starts(&[false]))
            })
            .is_some()
        );
        // A boot the daemon never ran in -- one that started the machine
        // again before it -- counts no start: the second boot's daemon is
        // the transcript's first start.
        let early = format!("{booted}{booted}{started}{stopped}");
        assert_eq!(
            super::daemon_ended(&early, &[], || Ok(starts(&[true]))),
            None
        );
        assert!(super::daemon_ended(&early, &[], || Ok(starts(&[false, true]))).is_some());
        // A transcript that cannot be read: unknown, and said so.
        assert_eq!(
            super::daemon_ended(&format!("{booted}{started}{stopped}"), &[], || {
                Err("the transcript's record 3 at byte 70 follows record 1".to_owned())
            })
            .as_deref(),
            Some(format!(
                "{ended}, and no reboot or stop the test ordered was under way; whether it had \
                 summed up its answers is unknown, as its transcript could not be read: the \
                 transcript's record 3 at byte 70 follows record 1"
            ))
            .as_deref()
        );
    }
}
