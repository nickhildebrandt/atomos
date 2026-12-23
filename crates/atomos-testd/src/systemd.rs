// SPDX-License-Identifier: Apache-2.0

//! systemd's manager, asked to forget every unit's count of starts before a
//! claim is broken and before it is mended.
//!
//! systemd refuses a unit's sixth start within ten seconds
//! (`StartLimitBurst=`, `StartLimitIntervalSec=`): a guard against a daemon
//! that fails over and over. The breaking run stops and starts the same
//! daemon for claim after claim -- the clock's keeper for each of a dozen
//! of its claims, Kea for each network it serves -- and met that guard,
//! which judged the next claim on a unit systemd would not start (stage 3
//! at 758cedc9). Each
//! breaker and each mend is an experiment of its own: begun with systemd's
//! memory of the ones before it forgotten, it meets the guard only where it
//! is itself the daemon that fails over and over.
//!
//! Asked by `systemctl reset-failed`, which as root speaks to PID 1 on its
//! own socket, `/run/systemd/private`, rather than over the bus: a `bus:`
//! claim's breaker stops the bus, and its mend, which starts it again, is
//! preceded by the question. Run as the daemon runs every breaker's script
//! ([`crate::answer::output_within`]).
//!
//! Not by libdbus as a peer of that socket, which was tried first: libdbus
//! sends a call in the packet that ends its authentication (`BEGIN`), and
//! systemd 257's own D-Bus server leaves a call that came in one read with
//! `BEGIN` unread until more arrives -- a third of the calls waited out
//! their time, on the machine and against a user's manager alike, where
//! `systemctl`, whose library sends its authentication whole before it
//! calls, answered every one of 200 in a second.

use std::time::Duration;

use crate::answer;

/// What asks PID 1 to forget every unit's failed state and count of
/// starts: `systemctl reset-failed` without a unit -- the script that
/// breaks or mends a claim is the build's, and names its units to systemd,
/// not to the daemon.
pub(crate) const FORGET: &str = "systemctl reset-failed";

/// How long systemd is given to answer: it forgets at once, and a manager
/// that does not answer within this is one no breaker could restart a unit
/// of either.
const PATIENCE: Duration = Duration::from_secs(10);

/// Ask systemd's manager to forget every unit's failed state and count of
/// starts, by `asking`, a script `sh -c` runs.
pub(crate) fn forget_starts(asking: &str) -> Result<(), String> {
    forget_starts_within(asking, PATIENCE)
}

/// [`forget_starts`], with how long it may take as an argument, so that a
/// test of the limit does not wait for it.
fn forget_starts_within(asking: &str, patience: Duration) -> Result<(), String> {
    match answer::output_within(&["sh", "-c", asking], patience) {
        Ok(ran) if ran.worked => Ok(()),
        Ok(ran) => Err(format!(
            "systemd did not forget its units' starts: {}",
            ran.said.trim()
        )),
        Err(why) => Err(format!(
            "systemd could not be asked to forget its units' starts: {why}"
        )),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::time::Duration;

    use super::{FORGET, forget_starts, forget_starts_within};
    use stand_in::Manager;

    /// A manager of a test's own: a script that counts each time it is
    /// asked, in a directory of its own, and refuses as systemd refuses a
    /// caller that may not.
    pub(crate) mod stand_in {
        /// The manager, gone with the test.
        pub(crate) struct Manager {
            directory: tempfile::TempDir,
            /// What asks it.
            pub(crate) command: String,
        }

        impl Manager {
            /// A manager that forgets every unit's starts each time it is asked.
            pub(crate) fn forgetting() -> Self {
                Self::start(u32::MAX)
            }

            /// A manager that forgets the first `forgets` times it is asked, and
            /// refuses every time after.
            pub(crate) fn start(forgets: u32) -> Self {
                let directory = tempfile::Builder::new()
                    .prefix("atomos-testd-systemd-")
                    .tempdir()
                    .expect("a directory of the test's own");
                let command = format!(
                    "asked='{}'; before=$(cat \"$asked\" 2>/dev/null | wc -l); echo asked >> \
                     \"$asked\"; [ \"$before\" -lt {forgets} ] || {{ echo 'Access denied' >&2; \
                     exit 1; }}",
                    directory.path().join("asked").display()
                );
                Self { directory, command }
            }

            /// How many times it has been asked so far.
            pub(crate) fn times_asked(&self) -> usize {
                std::fs::read_to_string(self.directory.path().join("asked"))
                    .map_or(0, |asked| asked.lines().count())
            }
        }
    }

    #[test]
    fn the_manager_is_asked_to_forget_every_unit_s_starts() {
        // As `systemctl` asks PID 1 as root: every unit, none named.
        assert_eq!(FORGET, "systemctl reset-failed");
        let manager = Manager::forgetting();
        assert_eq!(manager.times_asked(), 0);
        assert_eq!(forget_starts(&manager.command), Ok(()));
        assert_eq!(manager.times_asked(), 1);
        // Asked each time.
        assert_eq!(forget_starts(&manager.command), Ok(()));
        assert_eq!(manager.times_asked(), 2);
    }

    #[test]
    fn a_manager_that_refuses_or_does_not_answer_is_said_to_have() {
        let manager = Manager::start(1);
        assert_eq!(forget_starts(&manager.command), Ok(()));
        assert_eq!(
            forget_starts(&manager.command),
            Err("systemd did not forget its units' starts: Access denied".to_owned())
        );
        // A question that does not end in its time.
        let why = forget_starts_within("exec sleep 5", Duration::from_millis(100))
            .expect_err("no answer");
        assert!(
            why.starts_with("systemd could not be asked to forget its units' starts: "),
            "{why}"
        );
    }
}
