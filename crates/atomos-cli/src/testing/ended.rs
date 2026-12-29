// SPDX-License-Identifier: Apache-2.0

//! How a machine's console says its test daemon ended: systemd's word that
//! the daemon's unit failed, or its clean end where no reboot the test
//! ordered explains it -- what ends a wait on the machine at once, never at
//! its patience (the flagship's breaking run of 2026-12-27, and QA's look
//! of 35acee83df, whose ordered reboots ended their waits). The console
//! carries systemd's and the kernel's words alone here; whether the daemon
//! had summed up its answers is read on its own line, where no other
//! writer's words can cut it (roadmap M3.351).

use atomos_test_world::answer::Speaker;
use atomos_test_world::summary::Summary;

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
/// exit 0, or by SIGTERM, which its unit counts as no failure
/// (`SuccessExitStatus=SIGTERM`, atomos-test-image's unit): a stop.
const DAEMON_DEACTIVATED: &str = "atomos-testd.service: Deactivated successfully.";

/// Whether the daemon said its summary in the `boot`th of its machine's
/// boots (counted from 0), on its own line, `daemon`: the records read off
/// the line, parted by the boot each was said in
/// ([`atomos_test_world::answer::boots`]). A daemon serves its line until it
/// is stopped (docs/boot/testd.md, "Asked on its line"), so its clean end
/// after its summary is a stop it had no say in; before it, an end no answer
/// of its can be waited for past.
fn summed_on_its_line(daemon: &str, boot: usize) -> bool {
    atomos_test_world::answer::boots(daemon)
        .get(boot)
        .is_some_and(|said| {
            said.lines().any(|line| {
                Summary::read(line).is_some_and(|summary| summary.speaker() == Speaker::Machine)
            })
        })
}

/// Which of the daemon's boots on its line, counted from 0, is the one of
/// the console's boot that `at` lies in, in what the console `said`: as
/// many as the boots before it that systemd named the daemon's unit in. The
/// daemon's first word on its line each boot is the boot's ID, so its boots
/// there are the console's boots it ran in, in order; a boot it never ran
/// in says nothing on its line.
fn daemon_boot(said: &str, at: usize) -> usize {
    let begun = said[..at].rfind(BOOTED).unwrap_or(0);
    said[..begun]
        .split(BOOTED)
        .filter(|boot| boot.contains(DAEMON_UNIT))
        .count()
}

/// Why the test's daemon ended, where it did, in all a machine `said` on
/// its console over every boot: systemd's word that its unit failed, with
/// the kernel's last kill for memory before it, if any -- before a reboot
/// as after it; or its unit's clean end before that boot's daemon summed up
/// its answers on its own line, outside every span of `ordered` -- the
/// console's offsets from an order the test gave that the machine reboot or
/// stop, to its end (the harness machine's `Running::ordered`): a SIGTERM
/// no order sent. `daemon` reads what the daemon said on its line, asked
/// only where the console shows such a clean end; none where the machine
/// has no line, whose daemon ends after its round as it should, and which
/// is never waited for to say a daemon's line. A line that cannot be read
/// leaves unknown whether the daemon summed up: the first such clean end is
/// said with why its line could not be read, never as an end before the
/// summary.
pub(super) fn daemon_ended(
    said: &str,
    ordered: &[(usize, Option<usize>)],
    daemon: impl FnOnce() -> Option<Result<String, std::io::Error>>,
) -> Option<String> {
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
    let daemon = match daemon()? {
        Ok(daemon) => daemon,
        Err(why) => {
            return unordered.next().map(|at| {
                format!(
                    "{}, and no reboot or stop the test ordered was under way; whether it had \
                     summed up its answers is unknown, as its line could not be read: {why}",
                    line(at)
                )
            });
        }
    };
    unordered
        .find(|&at| !summed_on_its_line(&daemon, daemon_boot(said, at)))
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
    /// What the daemon said on its line, a boot for each of `summed`, each
    /// summed up where it says so.
    fn line(summed: &[bool]) -> String {
        use std::fmt::Write as _;
        let mut said = String::new();
        for (boot, summed) in summed.iter().enumerate() {
            write!(said, "TESTD booted {boot}\nTESTD round 1\n").expect("written");
            if *summed {
                said.push_str(
                    "TESTD summary 12 answered, 0 failed, 0 elsewhere, 0 unbuilt, 0 unjudged\n",
                );
            }
        }
        said
    }

    /// Requirement: an ordered stop of the daemon -- a reboot the test asked
    /// for -- ends no wait, and every way the daemon truly ends ends one at
    /// once, before a reboot and after it: a failure systemd says, and a
    /// clean end by a SIGTERM no order sent, before its boot's summary on
    /// its own line (the coordinator's ruling of 2026-12-27 on QA's nine
    /// reboot reds). Technique: decision table over recorded console texts
    /// and the daemon's line beside them. Oracle: systemd.service(5)'s
    /// results, as systemd says them on the console.
    #[test]
    fn an_ordered_reboot_passes_and_every_end_of_the_daemon_is_seen() {
        let booted = "[    0.000000] Linux version 6.12.122+deb13-amd64\n";
        let rebooting = "[  211.8] systemd[1]: Stopping atomos-testd.service...\n";
        let stopped = "[  211.9] systemd[1]: atomos-testd.service: Deactivated successfully.\n";
        let ended = "[  211.9] systemd[1]: atomos-testd.service: Deactivated successfully.";
        let failed = |result: &str| {
            format!("[  212.0] systemd[1]: atomos-testd.service: Failed with result '{result}'.\n")
        };
        let lined = |summed: &[bool]| {
            let said = line(summed);
            move || Some(Ok(said))
        };
        // An ordered reboot: its stop lies in the order's span, and the
        // daemon of the next boot answers again.
        let before = format!("{booted}{rebooting}");
        let rebooted = format!("{before}{stopped}{booted}");
        let ordered = [(before.len() - rebooting.len(), Some(rebooted.len()))];
        assert_eq!(
            super::daemon_ended(&rebooted, &ordered, lined(&[false, false])),
            None
        );
        // A SIGTERM no order sent, before the boot's summary on its line:
        // seen, in the first boot and after an ordered reboot; after the
        // summary, a stop the daemon had no say in, which ends no wait.
        let stray = format!("{booted}{stopped}");
        assert_eq!(
            super::daemon_ended(&stray, &[], lined(&[false])).as_deref(),
            Some(format!(
                "{ended}, before it summed up its answers, and no reboot or stop the test \
                 ordered was under way"
            ))
            .as_deref()
        );
        assert!(
            super::daemon_ended(
                &format!("{rebooted}{stopped}"),
                &ordered,
                lined(&[true, false])
            )
            .is_some()
        );
        assert_eq!(super::daemon_ended(&stray, &[], lined(&[true])), None);
        // Each boot is held to its own summary: the first boot's does not
        // stand for the second's, nor the second's for the first's.
        let twice = format!("{booted}{stopped}{booted}{stopped}");
        assert!(super::daemon_ended(&twice, &[], lined(&[true, false])).is_some());
        assert!(super::daemon_ended(&twice, &[], lined(&[false, true])).is_some());
        assert_eq!(super::daemon_ended(&twice, &[], lined(&[true, true])), None);
        // A boot the daemon never ran in -- the stand-in for atomos Setup's,
        // which starts the machine again before the daemon's target -- has
        // no stretch on its line: the next boot's end is held to the
        // line's first.
        let sealed =
            format!("{booted}[    3.2] atomos-test-setup[1]: installed\n{booted}{stopped}");
        assert_eq!(super::daemon_ended(&sealed, &[], lined(&[true])), None);
        assert!(super::daemon_ended(&sealed, &[], lined(&[false])).is_some());
        // A daemon that said nothing on its line ended before its summary.
        assert!(super::daemon_ended(&stray, &[], || Some(Ok(String::new()))).is_some());
        // A machine without a line: its daemon ends after its round as it
        // should, and nothing waits for its line; the line is asked only
        // where the console shows an end no order explains -- once for the
        // stray end, never for the ordered one.
        let asked = std::cell::Cell::new(0);
        let counted = || {
            asked.set(asked.get() + 1);
            None
        };
        assert_eq!(super::daemon_ended(&stray, &[], counted), None);
        assert_eq!(super::daemon_ended(&rebooted, &ordered, counted), None);
        assert_eq!(asked.get(), 1);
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
                    super::daemon_ended(&said, &ordered, lined(&[true, true])).as_deref(),
                    Some(line),
                    "{said}"
                );
            }
        }
    }

    /// Requirement: a kernel line written into the daemon's words on the
    /// console changes no judgement of how the daemon ended -- its summary
    /// is read on its own line (roadmap M3.351). Technique: the consoles of
    /// kept runs, the daemon then stopped by no order: the kernel's line
    /// about 802.1Q after the daemon's summary, before its line's end (the
    /// prober's console of foldtrainf's mem-s2 run, 2026-12-27, line 1146);
    /// and the same line in the middle of its words, as the kernel's "32-bit
    /// emulation disabled" stood in the middle of `TESTD ok` (landmends'
    /// cluster run 5b, 2026-12-25) -- which the console's reader read as no
    /// summary, and so as a daemon that ended before it. Oracle: the
    /// daemon's line, where its summary stands whole.
    #[test]
    fn a_summary_a_kernel_line_cut_on_the_console_is_read_whole_on_the_line() {
        let booted = "[    0.000000] Linux version 6.12.122+deb13-amd64\n";
        let ended = "[   97.021882] systemd[1]: atomos-testd.service: Deactivated successfully.\n";
        let kernel = "[   25.790780] 8021q: 802.1Q VLAN Support v1.8\r\n";
        for summary in [
            format!(
                "[   25.200878] atomos-testd[436]: TESTD summary 206 answered, 0 failed, 8 \
                 elsewhere, 0 unbuilt, 0 unjudged{kernel}\r\n"
            ),
            format!(
                "[   25.200878] atomos-testd[436]: TESTD sum{kernel}mary 206 answered, 0 \
                 failed, 8 elsewhere, 0 unbuilt, 0 unjudged\r\n"
            ),
        ] {
            let console = format!("{booted}{summary}{ended}");
            assert_eq!(
                super::daemon_ended(&console, &[], || Some(Ok(line(&[true])))),
                None,
                "the summary stands whole on the daemon's line: {console}"
            );
            // And the same console with a daemon that never summed up: the
            // end is seen.
            assert!(super::daemon_ended(&console, &[], || Some(Ok(line(&[false])))).is_some());
        }
    }

    /// Requirement: a clean end no order explains, on a machine whose line
    /// cannot be read, is said with why the line could not be read -- never
    /// as an end before the summary, which the daemon may have said (the
    /// review of consoleanswers, 2026-12-29, finding 4). Technique: the
    /// console of a stray stop beside a line whose read failed, and beside
    /// an ordered stop. Oracle: the error read, in the judgement's words.
    #[test]
    fn a_line_that_cannot_be_read_is_said_never_read_as_no_summary() {
        let booted = "[    0.000000] Linux version 6.12.122+deb13-amd64\n";
        let ended = "[   97.0] systemd[1]: atomos-testd.service: Deactivated successfully.";
        let unread = || Some(Err(std::io::Error::other("no such log")));
        let stray = format!("{booted}{ended}\n{booted}{ended}\n");
        assert_eq!(
            super::daemon_ended(&stray, &[], unread).as_deref(),
            Some(format!(
                "{ended}, and no reboot or stop the test ordered was under way; whether it had \
                 summed up its answers is unknown, as its line could not be read: no such log"
            ))
            .as_deref()
        );
        // An ordered stop asks nothing of the line, so its read fails no wait.
        assert_eq!(super::daemon_ended(&stray, &[(0, None)], unread), None);
    }
}
