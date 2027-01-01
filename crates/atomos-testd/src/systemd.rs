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

/// What a mend that started a service again waits for before its claim is
/// asked again: the service finished starting, not merely its unit active.
///
/// systemd calls a unit started as its `Type=` says -- for most, as its
/// process forked or said it was ready, and that is their start finished.
/// NetworkManager's unit is `Type=dbus`: started as it takes its name on the
/// bus, while its own startup -- its devices taken up, the supplicant's
/// interfaces made -- goes on for a second or more, which it says by its
/// `Startup` property. A breaker run in that second meets a daemon still
/// starting: NetworkManager, seeing the supplicant's name go, asked the bus
/// to start it again, and that start replaced the breaker's stop
/// (`Job for wpa_supplicant.service canceled.`, the WLAN test, 2026-12-24).
/// So a mend waits for NetworkManager's own word, where it runs, as its
/// `NetworkManager-wait-online.service` waits for it: `nm-online
/// --wait-for-startup`, bounded.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Startup {
    /// Whether NetworkManager runs: a machine without it waits for nothing.
    pub(crate) runs: &'static [&'static str],
    /// Its own wait for its startup's end, within [`STARTUP_WITHIN`].
    pub(crate) finished: &'static [&'static str],
}

/// The machine's: NetworkManager's unit asked, and its own program waited
/// on.
pub(crate) const STARTUP: Startup = Startup {
    runs: &[
        "systemctl",
        "is-active",
        "--quiet",
        "NetworkManager.service",
    ],
    finished: &["nm-online", "--wait-for-startup", "--quiet", "--timeout=60"],
};

/// How long NetworkManager is given to finish starting: the sixty seconds
/// its `--timeout=60` says, which cover its default `ipv4.dhcp-timeout` of
/// 45 s for a device it takes up at its start
/// ([`crate::settling::SETTLING`]), and ten more for the program to end.
const STARTUP_WITHIN: Duration = Duration::from_secs(70);

/// Wait until what `startup` asks of says it finished starting, where it
/// runs: why not, where it did not within its time.
pub(crate) fn finished_starting(startup: Startup) -> Result<(), String> {
    let runs = answer::output_within(startup.runs, PATIENCE).is_ok_and(|ran| ran.worked);
    if !runs {
        return Ok(());
    }
    match answer::output_within(startup.finished, STARTUP_WITHIN) {
        Ok(ran) if ran.worked => Ok(()),
        Ok(ran) => Err(format!(
            "NetworkManager did not say it finished starting: {}",
            ran.said.trim()
        )),
        Err(why) => Err(format!(
            "NetworkManager's startup could not be waited for: {why}"
        )),
    }
}

/// Ask `machine`'s manager to forget every unit's failed state and count
/// of starts ([`forget_starts`]), and the daemon what it carried of the
/// units' restarts with it ([`crate::units::Kept::forget`]): what an
/// experiment -- a breaker, a mend -- begins with, of its own. Where the
/// manager did not forget, the daemon forgets nothing either.
pub(crate) fn forget(machine: Machine<'_>) -> Result<(), String> {
    forget_starts(machine.forget)?;
    machine.kept.forget();
    Ok(())
}

/// The unit restarted, as an operator restarts it -- an act among a test's
/// steps (decision 0277 §3) -- by `systemctl` at `systemctl`, which waits
/// for the start to finish as the unit's `Type=` says, `manager`'s memory
/// of every unit's starts forgotten first, as a breaker's is: a scenario
/// that restarts a unit is no daemon failing over and over. The restarts
/// the manager counted until then are read first and carried once it has
/// forgotten them, by the daemon ([`crate::units::Kept::carry`]): an act
/// is no experiment, and a service that restarted on its own before it is
/// not steady after it. Where the manager did not forget, nothing is
/// carried, its count being its own still. Why not, where it could not be.
pub(crate) fn restarted(manager: Machine<'_>, systemctl: &str, unit: &str) -> Result<(), String> {
    let counted = manager.kept.counted(manager.run);
    forget_starts(manager.forget)?;
    manager.kept.carry(counted);
    let ran = answer::output_within(
        &[systemctl, "restart", "--", unit],
        atomos_test_world::steps::RESTARTING,
    )?;
    if ran.worked {
        return Ok(());
    }
    Err(format!(
        "systemctl restart {unit} exited with {}: {}",
        ran.status(),
        answer::shorten(ran.said.trim())
    ))
}

/// What a breaking run and an act ask of the machine: of its manager, what
/// makes it forget its units' starts ([`forget_starts`]), what a mend waits
/// for ([`finished_starting`]), what holds the units a breaker stops
/// ([`crate::held`]) and a unit's run ([`crate::units::read`]); the
/// journal a breaker's declared refusal is read in
/// ([`crate::refusals::excuse`]); and what the daemon keeps of the units'
/// restarts ([`crate::units::Kept`]).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Machine<'a> {
    /// A script `sh -c` runs: [`FORGET`] on the machine.
    pub(crate) forget: &'a str,
    /// [`STARTUP`] on the machine.
    pub(crate) startup: Startup,
    /// [`crate::held::MACHINE`] on the machine.
    pub(crate) units: crate::held::Units<'a>,
    /// The `journalctl` that reads it: the machine's own.
    pub(crate) journal: &'a str,
    /// A unit's run: [`crate::units::this_run`] on the machine.
    pub(crate) run: fn(&str) -> Result<crate::units::Run, String>,
    /// What the daemon keeps of the units' restarts: the boot's.
    pub(crate) kept: &'a crate::units::Kept,
    /// Where a unit a break holds is found, and the image's units read
    /// ([`crate::windows`]).
    pub(crate) windows: crate::windows::Places<'a>,
}

/// The machine's own manager and journal.
pub(crate) const MACHINE: Machine<'static> = Machine {
    forget: FORGET,
    startup: STARTUP,
    units: crate::held::MACHINE,
    journal: crate::journal::JOURNALCTL,
    run: crate::units::this_run,
    kept: &crate::units::BOOT,
    windows: crate::windows::MACHINE,
};

#[cfg(test)]
pub(crate) mod tests {
    use std::time::Duration;

    use super::{FORGET, Startup, finished_starting, forget_starts, forget_starts_within};
    use stand_in::Manager;

    /// Requirement decision 0277 §3 (`restart`, an act among a test's
    /// steps): the manager forgets every unit's starts, then `systemctl
    /// restart -- <unit>` restarts it; a unit systemctl refuses is said with
    /// what it said, and a manager that does not forget restarts nothing.
    /// Technique: example-based over a stand-in systemctl that logs its
    /// arguments; oracle: systemctl(1)'s command line and exit status.
    #[test]
    fn a_unit_is_restarted_once_its_manager_forgot_its_starts_and_a_refusal_is_said() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (systemctl, log) = (
            directory.path().join("systemctl"),
            directory.path().join("log"),
        );
        atomos_testkit::executable::write(
            &systemctl,
            format!(
                "#!/bin/sh\necho \"$*\" >> {log}\n[ \"$3\" = readings.service ] || {{ echo \
                 \"Unit $3 not found.\" >&2; exit 5; }}\n",
                log = log.display()
            ),
            0o755,
        );
        let systemctl = systemctl.to_str().expect("a path in UTF-8");
        let manager = Manager::forgetting();
        super::restarted(manager.machine(), systemctl, "readings.service").expect("restarted");
        assert_eq!(manager.times_asked(), 1, "its starts forgotten first");
        let why = super::restarted(manager.machine(), systemctl, "nothing.service")
            .expect_err("a unit systemd does not have");
        assert_eq!(
            why,
            "systemctl restart nothing.service exited with exit status: 5: Unit nothing.service \
             not found."
        );
        let refusing = Manager::start(0);
        let why = super::restarted(refusing.machine(), systemctl, "readings.service")
            .expect_err("a manager that does not forget");
        assert!(why.contains("Access denied"), "{why}");
        assert_eq!(
            std::fs::read_to_string(&log).expect("what systemctl was asked"),
            "restart -- readings.service\nrestart -- nothing.service\n",
            "nothing restarted where the manager did not forget"
        );
    }

    /// Verifies: REQ-SERVICES-35. Technique: state-transition. Oracle: specification.
    /// An act's restart carries the restarts the manager counted of every
    /// unit asked steady before it makes the manager forget them, and an
    /// experiment's forgetting forgets them too -- but not where the manager
    /// did not forget (docs/boot/testd.md, `unit-steady`; systemctl(1),
    /// `reset-failed` setting the restart counter to nought).
    #[test]
    fn an_act_carries_the_restarts_its_manager_forgets_and_an_experiment_forgets_them() {
        #[expect(
            clippy::unnecessary_wraps,
            reason = "a manager's read stood in for, which can fail"
        )]
        fn twice(_unit: &str) -> Result<crate::units::Run, String> {
            Ok(crate::units::Run {
                active: atomos_systemd_client::unit::ActiveState::Active,
                sub: "running".to_owned(),
                service: Some(crate::units::ServiceRun {
                    result: "success".to_owned(),
                    ended: crate::units::Ended::Not,
                    restarts: 2,
                    started: 1,
                }),
            })
        }
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let systemctl = directory.path().join("systemctl");
        atomos_testkit::executable::write(
            &systemctl,
            "#!/bin/sh
exit 0
",
            0o755,
        );
        let systemctl = systemctl.to_str().expect("a path in UTF-8");
        let manager = Manager::start(3);
        let machine = super::Machine {
            run: twice,
            ..manager.machine()
        };
        assert_eq!(manager.kept.carried("greeter.service"), Ok(0), "asked once");
        super::restarted(machine, systemctl, "readings.service").expect("restarted");
        assert_eq!(manager.kept.carried("greeter.service"), Ok(2));
        assert_eq!(super::forget(machine), Ok(()));
        assert_eq!(manager.kept.carried("greeter.service"), Ok(0));
        super::restarted(machine, systemctl, "readings.service").expect("restarted");
        assert_eq!(manager.kept.carried("greeter.service"), Ok(2));
        // The manager refuses its fourth question: nothing forgotten, and
        // nothing carried, its count being its own still.
        super::restarted(machine, systemctl, "readings.service")
            .expect_err("a manager that does not forget");
        assert_eq!(manager.kept.carried("greeter.service"), Ok(2));
        assert!(super::forget(machine).is_err());
        assert_eq!(manager.kept.carried("greeter.service"), Ok(2));
    }

    /// A manager of a test's own: a script that counts each time it is
    /// asked, in a directory of its own, and refuses as systemd refuses a
    /// caller that may not.
    pub(crate) mod stand_in {
        /// The manager, gone with the test.
        pub(crate) struct Manager {
            directory: tempfile::TempDir,
            /// What asks it.
            pub(crate) command: String,
            /// What holds the units a breaker stops, and the journal.
            pub(crate) units: crate::held::tests::StandIn,
            /// What the daemon keeps of the units' restarts, the test's own.
            pub(crate) kept: crate::units::Kept,
        }

        /// A unit's run that cannot be read: what the manager's stand-in
        /// says of every unit.
        pub(crate) fn unread(_unit: &str) -> Result<crate::units::Run, String> {
            Err("no manager to read it of".to_owned())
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
                Self {
                    directory,
                    command,
                    units: crate::held::tests::StandIn::reading(""),
                    kept: crate::units::Kept::new(),
                }
            }

            /// How many times it has been asked so far.
            pub(crate) fn times_asked(&self) -> usize {
                std::fs::read_to_string(self.directory.path().join("asked"))
                    .map_or(0, |asked| asked.lines().count())
            }

            /// It, on a machine without NetworkManager, whose units'
            /// runs are not read.
            pub(crate) fn machine(&self) -> super::super::Machine<'_> {
                super::super::Machine {
                    forget: &self.command,
                    startup: WITHOUT_NETWORK_MANAGER,
                    units: self.units.units(),
                    journal: crate::journal::JOURNALCTL,
                    run: unread,
                    kept: &self.kept,
                    // No drop-in laid: no window.
                    windows: crate::windows::Places {
                        runtime: "/nonexistent/atomos-test-runtime",
                        systemctl: "systemctl",
                    },
                }
            }
        }

        /// A machine NetworkManager does not run on: nothing is waited for.
        pub(crate) const WITHOUT_NETWORK_MANAGER: super::super::Startup = super::super::Startup {
            runs: &["false"],
            finished: &["false"],
        };
    }

    #[test]
    fn a_mend_waits_for_network_manager_to_finish_starting_where_it_runs() {
        // Not running: nothing waited for, whatever its wait would say.
        assert_eq!(finished_starting(stand_in::WITHOUT_NETWORK_MANAGER), Ok(()));
        // Running, and finished starting as its wait returns.
        let finished = Startup {
            runs: &["true"],
            finished: &["true"],
        };
        assert_eq!(finished_starting(finished), Ok(()));
        // Running, and not finished within its time: said, with what it said.
        let unfinished = Startup {
            runs: &["true"],
            finished: &["sh", "-c", "echo still starting >&2; exit 1"],
        };
        assert_eq!(
            finished_starting(unfinished),
            Err("NetworkManager did not say it finished starting: still starting".to_owned())
        );
        // A wait that cannot be run.
        let unrunnable = Startup {
            runs: &["true"],
            finished: &["/nonexistent/nm-online"],
        };
        let why = finished_starting(unrunnable).expect_err("not run");
        assert!(
            why.starts_with("NetworkManager's startup could not be waited for: "),
            "{why}"
        );
    }

    #[test]
    fn the_machine_waits_on_network_manager_s_own_word() {
        // As its wait-online unit waits: `nm-online` for its startup.
        assert_eq!(super::MACHINE.forget, FORGET);
        assert_eq!(super::MACHINE.units.runtime, crate::held::MACHINE.runtime);
        assert_eq!(
            super::STARTUP.runs,
            [
                "systemctl",
                "is-active",
                "--quiet",
                "NetworkManager.service"
            ]
        );
        assert_eq!(super::STARTUP.finished[0], "nm-online");
        assert!(super::STARTUP.finished.contains(&"--wait-for-startup"));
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
