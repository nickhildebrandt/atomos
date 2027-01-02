// SPDX-License-Identifier: Apache-2.0

//! A desktop machine powered off as a person powers it off -- its power
//! button pressed, logind's power-off -- puts no console on the screen
//! (decision 0269 point 3, as amended 2026-12-28; the coordinator's ruling
//! on the review of roadmap M22.726, and its ruling (b') of 2026-12-29):
//! nothing is printed on the way. A shutdown waits for one consoles' unit
//! alone, `atomos-consoles-halted.service`, which only a unit whose failure
//! halts the machine starts, so that the consoles are put back before the
//! halt. A session that fails as the power-off stops it -- one that
//! outlives its stop time, killed and failed -- starts the other as it
//! fails (`OnFailure=`), `atomos-consoles.service`, whose start the
//! shutdown ends as it ends every unit of the boot's: it never runs.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;

use atomos_testkit::qemu::plain;
use atomos_testkit::timeout::Timeout;

use super::desktop::{DesktopMachine, PROCESSORS, a_desktop_started};
use super::halted::CONSOLES_SAID;
use super::pooled::as_root;

/// The person's session's unit, whose failure starts the consoles' unit.
const SESSION: &str = "atomos-desktop@ada.service";

/// The test's drop-in over [`SESSION`], laid at run time: two seconds for
/// its stop (`TimeoutStopSec=`, systemd.service(5)), not its own, so that
/// the claim waits no longer than that for the session to fail. Not a
/// command of its stop (`ExecStop=`): the session's commands open its PAM
/// session, which logind refuses once the machine stops, and the session
/// fails for that (`status=224/PAM`) before its stop time ends.
const OUTLIVING: &str = "[Service]\nTimeoutStopSec=2s\n";

/// What makes the session outlive its stop time, run as root: a process
/// that ignores the signals of a stop (`SIGTERM`, `SIGHUP`) put into the
/// session's own control group, as a process of a session that does not
/// end when asked, so that systemd kills it once the stop time is up and
/// the session fails with the result `timeout`. Run by a unit of its own
/// (`systemd-run`, its `$` left to the shell): sshd's sessions see the
/// control groups read-only (`ProtectControlGroups=`).
fn outlasting_process() -> String {
    format!(
        "systemd-run --quiet --wait --expand-environment=no --unit=atomos-test-outliving \
         sh -c 'sh -c \"trap \\\"\\\" TERM HUP; exec sleep 600\" </dev/null >/dev/null 2>&1 & \
         echo $! > /sys/fs/cgroup$(systemctl show --property=ControlGroup --value {SESSION})/cgroup.procs'"
    )
}

/// What the kernel says as the framebuffer console takes the screen
/// (`fbcon_startup`'s line in `drivers/video/fbdev/core/fbcon.c`): the
/// consoles on it.
const TAKEN_OVER: &str = "Console: switching to colour frame buffer device";

/// What the consoles' program says once it put them on the screen:
/// `atomos-init`'s line, which its unit gives the journal, forwarded to
/// the serial line.
const PUT_BACK: &str = "every console is on the screen";

/// How a session that outlived its stop time says it failed, as systemd's
/// manager logs it and the test image's journal forwards it to the serial
/// line.
fn failed_for_its_stop_time() -> String {
    format!("{SESSION}: Failed with result 'timeout'")
}

/// What a power-off of the desktop machine built in `at` said on its serial
/// line: started from its disk with its person's `key`, its session --
/// made to outlive its stop time where `outliving` -- running, then its
/// power button pressed.
pub(crate) fn a_desktop_powered_off(at: &Path, key: &Path, outliving: bool) -> PoweredOff {
    let DesktopMachine {
        mut machine, port, ..
    } = a_desktop_started(at, at, key, PROCESSORS).session();
    if outliving {
        let directory = format!("/run/systemd/system/{SESSION}.d");
        as_root(
            port,
            &at.join("keys/ssh-root"),
            &format!(
                "mkdir -p {directory} && printf '{}' > {directory}/96-atomos-test-outliving.conf \
                 && systemctl daemon-reload && {}",
                OUTLIVING.replace('\n', "\\n"),
                outlasting_process()
            ),
        );
    }
    let said = machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    PoweredOff {
        said: plain(&said),
        outliving,
    }
}

/// Whether `line` says a consoles' unit ran: systemd's status line of it
/// -- `Starting`, `Finished`, `[FAILED]`, its name cut short to the
/// console's width -- or its program's word of the consoles put back
/// ([`PUT_BACK`]). Not the manager's other lines that name it: a start
/// the shutdown refuses or ends is said by one, and ran nothing.
fn a_consoles_unit_ran(line: &str) -> bool {
    line.contains(PUT_BACK)
        || (line.contains(CONSOLES_SAID)
            && ["Starting ", "Finished ", "[FAILED]"]
                .iter()
                .any(|said| line.contains(said)))
}

/// What a power-off said on the serial line, and whether its session was
/// made to outlive its stop time.
pub(crate) struct PoweredOff {
    /// What the serial line said up to the machine's end.
    pub(crate) said: String,
    /// Whether the session was made to outlive its stop time.
    pub(crate) outliving: bool,
}

impl PoweredOff {
    /// Nothing was put on the screen: the framebuffer console never took
    /// it -- the kernel's line of its takeover is nowhere on the serial
    /// line ([`TAKEN_OVER`]) -- and no consoles' unit ran: systemd's lines
    /// of either's start nowhere, nor the program's word of the consoles
    /// put back ([`PUT_BACK`]), where the session was made to outlive its
    /// stop time and failed for it too -- the start its failure queued is
    /// one the shutdown ends.
    pub(crate) fn put_no_consoles_on_the_screen(&self) {
        let tail = || super::booted::tail(&self.said);
        assert!(!self.said.contains(TAKEN_OVER), "{TAKEN_OVER}:\n{}", tail());
        let failed = failed_for_its_stop_time();
        assert_eq!(
            self.said.contains(&failed),
            self.outliving,
            "{failed:?} (outliving: {}):\n{}",
            self.outliving,
            tail()
        );
        let lines: Vec<&str> = self
            .said
            .lines()
            .filter(|line| a_consoles_unit_ran(line))
            .collect();
        assert!(lines.is_empty(), "a consoles' unit ran: {lines:#?}");
        println!(
            "powered off{}",
            if self.outliving {
                ": the session failed for its stop time, and the start it queued of the \
                 consoles' unit was ended with the boot's units"
            } else {
                ": the consoles' unit never started"
            }
        );
    }
}
