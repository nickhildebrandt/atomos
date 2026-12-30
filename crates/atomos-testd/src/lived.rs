// SPDX-License-Identifier: Apache-2.0

//! A leg of the long run (`live <seconds>` on the daemon's line,
//! docs/boot/testd.md; Q-266 as the owner widened it on 2026-12-20, roadmap
//! M0.78): the machine left to itself for that span of its own time, and
//! how much of it passed said once it has. The daemon's thread sleeps
//! through it as [`woken`](crate::woken) sleeps through its span; the
//! machine's time since it booted, `/proc/uptime` (`CLOCK_BOOTTIME`, which
//! no setting of the clock steps), is read at either end, and the
//! difference is what passed -- measured where only the machine keeps its
//! time, as on the virtual clock it leaps whenever the machine idles and no
//! clock outside it keeps pace (measurement 0108). The line is
//! `atomos_test_world::lived`'s.

use std::path::Path;
use std::time::Duration;

use atomos_test_world::lived::Lived;

/// The leg of `seconds` lived: the machine's time since it booted read from
/// `processes` (`/proc`), `pause` taken for the span, and read again --
/// what passed, or why it could not be read.
pub(crate) fn lived(
    processes: &Path,
    seconds: u64,
    pause: impl FnOnce(Duration),
) -> Result<Lived, String> {
    let before = uptime(processes)?;
    pause(Duration::from_secs(seconds));
    let after = uptime(processes)?;
    Ok(Lived {
        asked: seconds,
        passed: after.saturating_sub(before),
    })
}

/// The machine's time since it booted, in hundredths of a second, as
/// `processes` says it.
fn uptime(processes: &Path) -> Result<u64, String> {
    let file = processes.join("uptime");
    let said = std::fs::read_to_string(&file)
        .map_err(|error| format!("{}: {}", file.display(), atomos_error::said(&error)))?;
    crate::woken::uptime(&said).ok_or_else(|| format!("{} says no time", file.display()))
}

/// The line that says the leg, or why it could not be measured.
pub(crate) fn said(lived: Result<Lived, String>) -> String {
    lived.map_or_else(|why| Lived::failed(&why), |lived| lived.written())
}

#[cfg(test)]
mod tests {
    use atomos_test_world::lived::Lived;

    use super::{lived, said};

    /// Verifies: REQ-TEST-890. Technique: scenario, the machine's clock
    /// stood in for by a
    /// `/proc/uptime` of the test's own, moved while the daemon sleeps.
    /// Oracle: specification: what passed is the difference, in hundredths,
    /// and the pause is the span asked.
    #[test]
    fn a_leg_says_what_passed_of_the_machine_s_own_time_while_it_slept() {
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let uptime = at.path().join("uptime");
        std::fs::write(&uptime, "100.25 12.00\n").expect("written");
        let leg = lived(at.path(), 3600, |pause| {
            assert_eq!(pause.as_secs(), 3600);
            std::fs::write(&uptime, "3700.30 80.00\n").expect("written");
        });
        assert_eq!(
            leg,
            Ok(Lived {
                asked: 3600,
                passed: 360_005
            })
        );
        assert_eq!(said(leg), "TESTD lived 3600 360005");
    }

    /// Verifies: REQ-TEST-890. Technique: fault injection, at either end.
    /// Oracle: specification:
    /// a time that cannot be read is said as why, after a tab.
    #[test]
    fn a_time_that_cannot_be_read_is_said_as_why() {
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let gone = said(lived(at.path(), 1, |_| {}));
        assert!(
            gone.starts_with("TESTD lived failed\t") && gone.contains("uptime: "),
            "{gone}"
        );
        let uptime = at.path().join("uptime");
        std::fs::write(&uptime, "1.00 2.00\n").expect("written");
        let garbled = said(lived(at.path(), 1, |_| {
            std::fs::write(&uptime, "soon 2.00\n").expect("written");
        }));
        assert!(
            garbled.starts_with("TESTD lived failed\t") && garbled.ends_with("uptime says no time"),
            "{garbled}"
        );
    }

    /// Verifies: REQ-TEST-890. Technique: scenario, the daemon's own pause
    /// over the machine it
    /// runs on. Oracle: the host's `/proc/uptime` moved by at least the
    /// second asked.
    #[test]
    fn a_leg_of_a_second_on_this_machine_passes_a_second_of_its_own() {
        let leg = lived(
            std::path::Path::new(crate::woken::PROCESSES),
            1,
            crate::woken::paused,
        )
        .expect("this machine's uptime");
        assert!(leg.whole(), "{leg:?}");
    }
}
