// SPDX-License-Identifier: Apache-2.0

//! A desktop session's alarms on a machine that sleeps (decision 0138): a
//! person logged in, the Clocks closed, a timer started through the alarm
//! service's interface on the session bus, the machine suspended to memory
//! and woken by its real-time clock at the instant the service asked the
//! broker for, and the timer rung -- its notification sent on the
//! person's bus, the Clocks still closed -- and nobody else asking.
//!
//! Every wake is measured as well (measurement 0127, the wake's latency):
//! the instant asked for on the boot clock, QEMU's `SUSPEND` and `WAKEUP`
//! by QMP's own timestamps, the moment the guest says it returned from
//! sleep, and when the timer ended -- each printed on a line of its own
//! that starts with [`MEASURED`], with the guest's wall clock and boot
//! clock read at one moment, so that its instants can be set beside the
//! host's.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use atomos_config::schema::Target;
use atomos_config::schema::desktop::ALARMS_BUS_NAME;
use atomos_qemu::machine;
use atomos_testkit::qemu::{ClaimsTold, Machine, Said, asked, booted_from, plain};
use atomos_testkit::timeout::Timeout;

use super::booted::{claim_held, every_claim_it_makes_about_itself, it_handed_over, tail};
use super::building::{Starting, around, build_from, enrolled_firmware, output, started_from};
use super::desktop::{its_hardware, the_desktop_raised};
use super::kept::with_ssh_forwarded;
use super::login::{
    BOUNDED_CONFIGURATION, EXAMPLE_KEY, HELD_CONFIGURATION, SLEEPS, logged_in_as, output_as,
    ssh_as, written_as,
};
use super::vm::{changed_in_its_project, looked_up_as_recommended};
use crate::common::fixtures::edited;

/// What starts every line of a measurement.
pub(crate) const MEASURED: &str = "MEASURED 0127";

/// How the alarm service is asked, on `ada`'s session bus.
pub(crate) const CALL: &str = "busctl --user call de.ts13.atomos.Clocks.Alarms \
                               /de/ts13/atomos/Clocks/Alarms de.ts13.atomos.Clocks.Alarms";

/// A desktop session's machine, booted, and `ada` logged in for as long as
/// it lives.
pub(crate) struct Desktop {
    /// The machine.
    pub(crate) machine: Machine,
    /// The port its SSH is reached at.
    port: u16,
    /// `ada`'s key.
    key: PathBuf,
    /// root's key, which the build made.
    root: PathBuf,
    /// The login that keeps `ada`'s session, and so her service manager,
    /// there: closed as the value is dropped.
    session: Child,
    /// The proof that the machine's claims were told before the value was
    /// made, as one of them restarts the session: held, never read.
    _told: ClaimsTold,
}

impl Drop for Desktop {
    fn drop(&mut self) {
        let _ = self.session.kill();
        let _ = self.session.wait();
    }
}

impl Desktop {
    /// Ends the login that keeps `ada`'s session there, as dropping the
    /// value does -- its program hung up with its terminal --, and the
    /// connection kept for her other logins, a session of hers as well: for
    /// a step that asks what is left once her session ends.
    pub(crate) fn ended_her_held_login(&mut self) {
        super::connection::logins_ended("ada", self.port);
        let _ = self.session.kill();
        let _ = self.session.wait();
    }

    /// What `script` says, run by `user`; the test fails where it fails.
    fn run(&self, user: &str, script: &str) -> String {
        let key = if user == "root" {
            &self.root
        } else {
            &self.key
        };
        let (ran, said) = logged_in_as(user, self.port, key, script);
        assert!(ran, "{user}: {script}:\n{said}");
        said
    }

    /// Waits until `ada` logs in again, within `patience`: after a resume,
    /// on a connection made anew -- one kept from before the suspend may
    /// be cut, and would never ask whether a login is let in again.
    pub(crate) fn reachable(&self, patience: Duration) {
        super::connection::anew(self.port, super::connection::Again::Resumed);
        let until = std::time::Instant::now() + patience;
        while !logged_in_as("ada", self.port, &self.key, "true").0 {
            assert!(
                std::time::Instant::now() < until,
                "nobody logs in:\n{}",
                tail(&plain(&self.machine.said()))
            );
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): ada's login over ssh after a resume, asked again every second; the event it should wait on instead: the guest's word that it is back, the kernel's `PM: suspend exit` on the serial console (the serial log's growth, told by inotify's IN_MODIFY on the file QEMU writes the console to, each growth read once), after which the login is asked once"
            )]
            std::thread::sleep(Duration::from_secs(1));
        }
    }

    /// `ssh` to `user`, `ada` or root, with `script` to run: its bytes in
    /// and out are the caller's, unread as text.
    fn ssh_as(&self, user: &str, script: &str) -> Command {
        let key = if user == "root" {
            &self.root
        } else {
            &self.key
        };
        ssh_as(user, self.port, key, script)
    }

    /// `script` started by `user` over a login of its own, its standard
    /// input, output and error piped to the caller: a program the test
    /// talks to and reads while it runs, which ends with its input or the
    /// login.
    pub(crate) fn started(&self, user: &str, script: &str) -> Child {
        self.ssh_as(user, script)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("ssh runs")
    }

    /// The bytes of `ada`'s file at `path`, as they are.
    pub(crate) fn read_as_ada(&self, path: &str) -> Vec<u8> {
        output_as(
            "ada",
            self.port,
            &self.key,
            &format!("cat {path}"),
            Timeout::Scenario,
        )
    }

    /// `bytes` written to `ada`'s file at `path`.
    pub(crate) fn write_as_ada(&self, path: &str, bytes: &[u8]) {
        written_as("ada", self.port, &self.key, path, bytes);
    }

    /// `bytes` written to root's file at `path`.
    pub(crate) fn write_as_root(&self, path: &str, bytes: &[u8]) {
        written_as("root", self.port, &self.root, path, bytes);
    }

    /// What `script` says, run by `ada`.
    pub(crate) fn as_ada(&self, script: &str) -> String {
        self.run("ada", script)
    }

    /// Whether `script`, run by root, ended well, and what it said: for a
    /// program whose own status is a verdict the test reads.
    pub(crate) fn tried_as_root(&self, script: &str) -> (bool, String) {
        logged_in_as("root", self.port, &self.root, script)
    }

    /// What `script` says, run by root.
    pub(crate) fn as_root(&self, script: &str) -> String {
        self.run("root", script)
    }

    /// The journal's cursor now, once journald has stored every entry sent
    /// before ([`super::desktop_rest::synced_cursor`]).
    pub(crate) fn synced_cursor(&self) -> String {
        super::desktop_rest::synced_cursor(self.port, &self.root)
    }

    /// The boot's journal lines `selected` selects, with the wall clock's
    /// seconds before each (`short-unix`).
    pub(crate) fn journal(&self, selected: &str) -> String {
        self.as_root(&format!(
            "journalctl -b -q --no-pager -o short-unix {selected}"
        ))
    }

    /// The first journal line of `selected` that `matches`, waited for
    /// within `patience`.
    pub(crate) fn line_of(
        &self,
        selected: &str,
        matches: impl Fn(&str) -> bool,
        patience: Duration,
    ) -> String {
        let until = std::time::Instant::now() + patience;
        loop {
            let said = self.journal(selected);
            if let Some(line) = said.lines().find(|line| matches(line)) {
                return line.to_owned();
            }
            assert!(
                std::time::Instant::now() < until,
                "no such line of {selected}:\n{said}"
            );
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): a journal line of the selection, the journal read again over ssh every second; the event it should wait on instead: the line as journald writes it, followed by one `journalctl --follow` over a single ssh session whose output is read until the line"
            )]
            std::thread::sleep(Duration::from_secs(1));
        }
    }

    /// The guest's wall clock and boot clock, read at one moment, in
    /// seconds.
    pub(crate) fn clocks(&self) -> (f64, f64) {
        let said = self.as_root("date +%s.%N; cut -d ' ' -f 1 /proc/uptime");
        let mut numbers = said
            .split_whitespace()
            .map(|word| word.parse::<f64>().expect("a number"));
        (
            numbers.next().expect("the wall clock"),
            numbers.next().expect("the boot clock"),
        )
    }

    /// The machine started again from within, as a person restarts it --
    /// `systemctl reboot`, every unit stopped first --, asked of a timer of
    /// its own so that root's login that asks ends before the stop: waited
    /// for until the kernel says it starts again and the new boot's test
    /// daemon has told its claims, as one of them restarts the session;
    /// then until `ada` logs in again, her session held by a new login as
    /// the first was. The boot's ID before and after, which differ.
    pub(crate) fn rebooted(&mut self) -> (String, String) {
        const BOOT_ID: &str = "cat /proc/sys/kernel/random/boot_id";
        let before = self.as_root(BOOT_ID).trim().to_owned();
        // Where the new boot begins in the daemon's transcript.
        let from = self.machine.transcript().len();
        self.as_root("systemd-run -q --no-block --on-active=1 systemctl reboot");
        let said = self.machine.waiting_for(
            "the reboot, and the claims of the new boot told",
            Timeout::Boot.duration() * 2,
            |said| {
                said.contains(super::pooled::RESTARTING)
                    && said
                        .transcript()
                        .get(from..)
                        .is_some_and(|own| own.contains("TESTD summary"))
            },
        );
        // The new boot's own words, after the kernel's restart: handed
        // over, and every claim it makes held -- as its daemon's transcript
        // since the reboot says them --, as at the first.
        let console = plain(&said);
        let new = console
            .rsplit_once(super::pooled::RESTARTING)
            .map_or(console.as_str(), |(_, new)| new);
        it_handed_over(new);
        every_claim_it_makes_about_itself(&said.transcript().since(from), &[], 20);
        self.reachable(Timeout::Boot.duration());
        let _ = self.session.kill();
        let _ = self.session.wait();
        // A connection of its own, its turn in the firewall's limit taken
        // first, held until the login stands.
        let turn = super::connection::admitted_by_its_firewall(self.port);
        self.session = a_login_held(self.port, &self.key);
        let after = self.as_root(BOOT_ID).trim().to_owned();
        drop(turn);
        assert_ne!(before, after, "the machine did not start again");
        (before, after)
    }
}

/// `configuration`, the bounded machine's, its `users` list -- `ada`'s
/// entry, which a blank line ends before `ssh` -- followed by `others`.
fn with_people(configuration: &str, others: &str) -> String {
    let end = "\n\nssh:\n";
    assert!(
        configuration.contains(end),
        "the users list no longer ends before ssh:\n{configuration}"
    );
    configuration.replacen(end, &format!("\n{others}\nssh:\n"), 1)
}

/// A machine with a desktop session for `ada`, who logs in over SSH with a
/// key the test makes, root by the key its build made; booted with every
/// claim it makes held, and `ada` logged in for as long as the value lives.
/// On the desktop machine's own hardware: a desktop's session opens on a
/// screen, and the claims of it (its session manager running) hold only
/// where there is one.
pub(crate) fn a_desktop_to_log_in_to(at: &Path) -> Desktop {
    a_desktop_with(
        at,
        "",
        "",
        |network| its_hardware(at, network),
        &[],
        Target::Vm,
    )
    .0
}

/// [`a_desktop_to_log_in_to`], the desktop's detail raised by its image
/// ([`the_desktop_raised`]): what its services say at debug is in the
/// journal.
pub(crate) fn a_desktop_raised_to_log_in_to(at: &Path) -> Desktop {
    a_desktop_with(
        at,
        "",
        &the_desktop_raised(),
        |network| its_hardware(at, network),
        &[],
        Target::Vm,
    )
    .0
}

/// [`a_desktop_to_log_in_to`], built for the hardware it is installed on
/// ([`HELD_CONFIGURATION`]) rather than for a hypervisor: what holds the
/// way into sleep in memory is written for hardware alone (decision 0400,
/// item 12), so the test of it boots the desktop as hardware's -- its UKI
/// and its system in slot A of a disk around the test image, as a kiosk's
/// test boots one -- on the same machine of QEMU's.
pub(crate) fn a_desktop_installed_to_log_in_to(at: &Path) -> Desktop {
    a_desktop_with(
        at,
        "",
        "",
        |network| its_hardware(at, network),
        &[],
        Target::Installation,
    )
    .0
}

/// The disk a machine built for `target` starts from ([`a_machine_saying`]):
/// its fixture saying `also` besides, `others` the people beside `ada`,
/// `public` the key its administrator logs in with, with `ada`'s desktop
/// session or none (`with`); the disk its installer wrote, or one around
/// its test image.
fn desktop_disk(
    at: &Path,
    (others, also, with): (&str, &str, With),
    public: &str,
    target: Target,
) -> PathBuf {
    let fixture = match target {
        Target::Vm => BOUNDED_CONFIGURATION,
        Target::Installation => HELD_CONFIGURATION,
    };
    let configuration = changed_in_its_project(at, fixture, |fixture| {
        let desktop = match with {
            With::Desktop => format!("desktop:\n  users: [ada]\n{SLEEPS}"),
            With::NoDesktop => String::new(),
        };
        format!(
            "{}\n{desktop}{also}",
            with_people(&edited(&fixture, EXAMPLE_KEY, public), others)
        )
    });
    if with == With::Desktop {
        looked_up_as_recommended(at);
    }
    let image = build_from(at, &configuration.display().to_string());
    match target {
        Target::Vm => started_from(at),
        Target::Installation => {
            let disk = at.join("installed.qcow2");
            around(&disk, &image, &[], Starting::Built(&output(at, "efi")));
            disk
        }
    }
}

/// [`a_desktop_to_log_in_to`], its configuration saying `also` besides,
/// on the `hardware` the caller gives -- its disks beside the one the
/// machine starts from, which goes first, its card
/// plugged into the network the test reaches SSH through -- the claims
/// `judged_apart` names left to the caller, who reads each in what the
/// machine said as its claims were told -- its daemon's transcript
/// ([`claim_held`]) -- which is returned beside it: each of those held or
/// failed, and every other claim held. The machine's people are `ada` and
/// `others`, lines of its `users` list, each a person's account with no
/// desktop session (the session is one person's until the login screen
/// exists). It is built for `target`: a virtual machine started from the
/// disk its installer wrote, or hardware's image started from a disk
/// around its test image.
pub(crate) fn a_desktop_with(
    at: &Path,
    others: &str,
    also: &str,
    hardware: impl Fn(machine::Network) -> machine::Machine,
    judged_apart: &[&str],
    target: Target,
) -> (Desktop, Said) {
    a_machine_saying(
        at,
        (others, also, With::Desktop),
        hardware,
        judged_apart,
        target,
    )
}

/// Whether a machine of [`a_machine_saying`] has a desktop session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum With {
    /// `ada`'s desktop session, which asks where the machine is: its
    /// project chooses whom (`looked_up_as_recommended`).
    Desktop,
    /// None: its project chooses nobody to ask where it is, which a
    /// project with no desktop may not.
    NoDesktop,
}

/// The machine of [`BOUNDED_CONFIGURATION`] (of [`HELD_CONFIGURATION`] for
/// hardware's `target`), its people `ada` and `others` (as
/// [`a_desktop_with`] has them), its file saying `also` besides, with
/// `ada`'s desktop session or none, built and booted on `hardware` as
/// [`a_desktop_with`] boots a desktop: `ada` logged in for as long as the
/// value lives.
pub(crate) fn a_machine_saying(
    at: &Path,
    (others, also, with): (&str, &str, With),
    hardware: impl Fn(machine::Network) -> machine::Machine,
    judged_apart: &[&str],
    target: Target,
) -> (Desktop, Said) {
    let key = at.join("key");
    let made = atomos_testkit::run::command("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "alarms@test", "-f"])
        .arg(&key)
        .status()
        .expect("ssh-keygen runs; the effect stage checks that it is installed");
    assert!(made.success(), "no key was made");
    let public = std::fs::read_to_string(at.join("key.pub")).expect("its public half");
    let disk = desktop_disk(at, (others, also, with), public.trim(), target);
    let (machine, port) = with_ssh_forwarded(|network| {
        let given = hardware(network);
        Machine::start(
            &enrolled_firmware(&at.join("keys"), at),
            at,
            &machine::Machine {
                disks: std::iter::once(booted_from(&disk))
                    .chain(given.disks)
                    .collect(),
                ports: vec![asked(at)],
                ..given
            },
        )
    });
    Desktop::held(machine, port, (key, at.join("keys/ssh-root")), judged_apart)
}

impl Desktop {
    /// The desktop `machine` started, reached over SSH at `port` by `ada`'s
    /// key and root's, `keys`: its claims told and every one held but those
    /// `judged_apart` names, which the caller reads in what the machine said
    /// as they were told, returned beside it; `ada` logged in, her session
    /// online, for as long as the value lives.
    pub(crate) fn held(
        machine: Machine,
        port: u16,
        (key, root): (PathBuf, PathBuf),
        judged_apart: &[&str],
    ) -> (Self, Said) {
        let told = machine.claims_told();
        let said = told.said().plain();
        it_handed_over(&said);
        let failed: Vec<(&str, &str)> = judged_apart
            .iter()
            .filter(|claim| !claim_held(&said, claim))
            .map(|claim| (*claim, "judged by the test that asked for it apart"))
            .collect();
        every_claim_it_makes_about_itself(&said, &failed, 20);
        let until = std::time::Instant::now() + Timeout::Boot.duration();
        while !logged_in_as("ada", port, &key, "true").0 {
            assert!(
                std::time::Instant::now() < until,
                "nobody could log in:\n{}",
                tail(&plain(&machine.said()))
            );
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): ada's first login over ssh after the boot, asked again every three seconds; the event it should wait on instead: systemd-user-sessions' start, which lifts /run/nologin for every user but root, on the serial console (the serial log's growth, told by inotify's IN_MODIFY on the file QEMU writes the console to, each growth read once), after which the login is asked once"
            )]
            std::thread::sleep(Duration::from_secs(3));
        }
        // A connection of its own, its turn in the firewall's limit taken
        // first.
        let turn = super::connection::admitted_by_its_firewall(port);
        let session = a_login_held(port, &key);
        let desktop = Desktop {
            machine,
            port,
            key,
            root,
            session,
            _told: told,
        };
        // Her session there: logind says she is logged in, which is what the
        // broker asks of it.
        let until = std::time::Instant::now() + Timeout::Answer.duration();
        loop {
            let state = desktop.as_root("loginctl show-user ada -p State --value || true");
            if matches!(state.trim(), "online" | "active") {
                break;
            }
            assert!(
                std::time::Instant::now() < until,
                "ada's session is {state}"
            );
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): logind's state of ada's user, online or active, asked again over ssh every second; the event it should wait on instead: logind's UserNew signal for her, or her user's PropertiesChanged, on the system bus, watched by one `busctl monitor` over a single ssh session"
            )]
            std::thread::sleep(Duration::from_secs(1));
        }
        // Logged in, logind says: counted by now.
        drop(turn);
        (desktop, said)
    }
}

/// A login of `ada`'s, by `key` through `port`, that does nothing and stays
/// until it is killed: what keeps her session there. On a terminal of its
/// own (`-tt`), so that its program is hung up as its connection ends: a
/// session's processes outlive its end otherwise (`KillUserProcesses=no`,
/// logind's default), and her session with them.
fn a_login_held(port: u16, key: &Path) -> Child {
    atomos_testkit::run::command("ssh")
        .args(["-q", "-n", "-tt", "-i"])
        .arg(key)
        .args([
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "BatchMode=yes",
            "-p",
            &port.to_string(),
            "ada@127.0.0.1",
            "exec sleep infinity",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("ssh runs")
}

/// QMP's timestamp of an event's line, in seconds of the host's wall
/// clock: `{"timestamp": {"seconds": 1, "microseconds": 2}, ...}`.
pub(crate) fn stamped(line: &str) -> f64 {
    let number = |field: &str| -> f64 {
        let (_, after) = line
            .split_once(&format!("\"{field}\":"))
            .unwrap_or_else(|| panic!("no {field} in {line}"));
        after
            .trim_start()
            .split(|c: char| !c.is_ascii_digit())
            .next()
            .and_then(|digits| digits.parse().ok())
            .unwrap_or_else(|| panic!("no number of {field} in {line}"))
    };
    number("seconds") + number("microseconds") / 1e6
}

/// The seconds of the wall clock a `short-unix` journal line starts with.
pub(crate) fn at_of(line: &str) -> f64 {
    line.split_whitespace()
        .next()
        .and_then(|seconds| seconds.parse().ok())
        .unwrap_or_else(|| panic!("no moment in {line}"))
}

/// The instant of the boot clock a broker's line says was asked for:
/// `... asks to wake the machine at 1234.567 s of the boot clock, ...`.
pub(crate) fn asked_for(line: &str) -> f64 {
    line.split_once("asks to wake the machine at ")
        .and_then(|(_, after)| after.split_whitespace().next())
        .and_then(|seconds| seconds.parse().ok())
        .unwrap_or_else(|| panic!("no instant in {line}"))
}

/// The Clocks app's unit of the person's service manager, which the
/// session bus starts when the Clocks are opened -- by a launcher, or by
/// the alarm service for an alarm that rings -- and nothing else starts.
fn clocks() -> String {
    atomos_app_id::app_unit(atomos_config::schema::desktop::CLOCKS.word())
}

/// The unit of the person's service manager that watches her session bus
/// while a timer runs, and says every message it sees in the journal.
const WATCHED: &str = "bus-watched";

/// Whether the Clocks app runs, as the person's service manager says it:
/// `active`, `inactive`.
fn clocks_state(desktop: &Desktop) -> String {
    desktop
        .as_ada(&format!(
            "systemctl --user is-active '{}' || true",
            clocks()
        ))
        .trim()
        .to_owned()
}

/// The Clocks closed, as a person closes them -- stopped, and never started
/// again until they are opened -- and the person's bus watched for the
/// notification a timer rings with: the alarm service stopped first, so
/// that the name it takes when the timer starts it is in the capture, and
/// the watch known to see the bus before anything is asked.
fn clocks_closed_and_bus_watched(desktop: &Desktop) {
    desktop.as_ada(&format!(
        "systemctl --user stop '{}' {} && systemd-run --user -q --unit={WATCHED} \
         busctl --user monitor --json=short",
        clocks(),
        atomos_wake_interface::SERVICE
    ));
    assert_eq!(
        clocks_state(desktop),
        "inactive",
        "the Clocks are not closed"
    );
    let until = std::time::Instant::now() + Timeout::Answer.duration();
    loop {
        desktop.as_ada("busctl --user call org.freedesktop.DBus / org.freedesktop.DBus GetId");
        let watched = desktop.journal(&format!("_SYSTEMD_USER_UNIT={WATCHED}.service"));
        if watched.contains("\"member\":\"GetId\"") {
            break;
        }
        assert!(
            std::time::Instant::now() < until,
            "the bus is not watched:\n{}",
            tail(&watched)
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the bus monitor attached, proven by a GetId it saw in its journal, the call made and the journal read again every second; the event it should wait on instead: the bus's NameOwnerChanged that releases the monitor's unique name as BecomeMonitor takes its connection (the D-Bus specification), watched over one ssh session, after which GetId is asked once"
        )]
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// The unique name that took `name` on the bus last, as busctl's JSON
/// lines of `NameOwnerChanged` -- the name, its old owner, its new one --
/// say it in `watched`.
fn owner_of(watched: &str, name: &str) -> Option<String> {
    let taken = format!("\"data\":[\"{name}\",\"\",\"");
    watched
        .lines()
        .filter(|line| line.contains("\"member\":\"NameOwnerChanged\""))
        .filter_map(|line| line.split_once(&taken))
        .filter_map(|(_, rest)| rest.split('"').next())
        .rfind(|owner| !owner.is_empty())
        .map(str::to_owned)
}

/// The notifications `owner` sent to the freedesktop notification server,
/// as busctl's JSON lines in `watched` say them.
fn notified_by<'a>(watched: &'a str, owner: &str) -> Vec<&'a str> {
    let sender = format!("\"sender\":\"{owner}\"");
    watched
        .lines()
        .filter(|line| {
            line.contains("\"member\":\"Notify\"")
                && line.contains("\"destination\":\"org.freedesktop.Notifications\"")
                && line.contains(&sender)
        })
        .collect()
}

/// Rung with the Clocks closed: the timer's notification sent to the
/// freedesktop notification server -- where GLib sends it while no shell
/// holds GTK's -- by the alarm service itself, the unique name that took
/// its name in the same capture; and the Clocks never started for it, as a
/// timer asks nothing of the person. The bus is watched no longer.
fn rung_with_the_clocks_closed(desktop: &Desktop) {
    let watched = desktop.journal(&format!("_SYSTEMD_USER_UNIT={WATCHED}.service"));
    let owner = owner_of(&watched, ALARMS_BUS_NAME.word()).unwrap_or_else(|| {
        panic!(
            "the alarm service never took {ALARMS_BUS_NAME} on the watched bus:\n{}",
            tail(&watched)
        )
    });
    let rung = notified_by(&watched, &owner);
    for line in &rung {
        println!("{MEASURED} notified by {owner} {line}");
    }
    assert!(
        !rung.is_empty(),
        "the alarm service, {owner}, sent no notification:\n{}",
        tail(&watched)
    );
    assert_eq!(
        clocks_state(desktop),
        "inactive",
        "the Clocks were started for the timer"
    );
    desktop.as_ada(&format!("systemctl --user stop {WATCHED}.service"));
}

/// A timer of the alarm service's, `seconds` long, as its interface takes
/// one: set, stopped, then started.
pub(crate) fn timer_started(desktop: &Desktop, id: &str, seconds: u32) {
    desktop.as_ada(&format!(
        "{CALL} SetTimer 'a{{sv}}' 4 id s {id} duration x {seconds} name s '' state s stopped \
         && {CALL} StartTimer s {id}"
    ));
}

/// The guest's processors and kernel, and the host's with its QEMU, for
/// the measurement's record.
pub(crate) fn hardware_said(desktop: &Desktop) {
    let hardware = desktop.as_root("nproc; uname -r");
    println!(
        "{MEASURED} guest {}",
        hardware.split_whitespace().collect::<Vec<_>>().join(" ")
    );
    let version = desktop
        .machine
        .monitor()
        .and_then(|mut qmp| qmp.asked(r#"{"execute": "query-version"}"#))
        .unwrap_or_default();
    println!(
        "{MEASURED} host nproc={} kernel={} qemu={} cpu={:?}",
        std::thread::available_parallelism().map_or(0, std::num::NonZero::get),
        std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .unwrap_or_default()
            .trim(),
        version.trim(),
        std::fs::read_to_string("/proc/cpuinfo")
            .unwrap_or_default()
            .lines()
            .find_map(|line| line.strip_prefix("model name\t: "))
            .unwrap_or("")
    );
}

/// A timer of 90 seconds started, the machine suspended, woken by its
/// real-time clock at the instant the service asked for, and the timer
/// ended: each instant printed for measurement 0127.
pub(crate) fn a_timer_wakes_the_machine(desktop: &Desktop) {
    // The timer, and the wake its service asks for: 90 seconds less the
    // lead of 30, on the boot clock.
    let id = "0123456789abcdef0123456789abcdef";
    clocks_closed_and_bus_watched(desktop);
    let started = desktop.clocks();
    timer_started(desktop, id, 90);
    let asked = desktop.line_of(
        "-u atomos-wake",
        |line| line.contains("alarm service asks to wake the machine at "),
        Timeout::Answer.duration(),
    );
    let instant = asked_for(&asked);
    let clocks = desktop.clocks();
    let wall_of_instant = clocks.0 + (instant - clocks.1);
    println!(
        "{MEASURED} started wall={:.6} boot={:.6}",
        started.0, started.1
    );
    println!("{MEASURED} asked line={asked:?}");
    println!(
        "{MEASURED} asked boot={instant:.3} wall={wall_of_instant:.3} (clocks read wall={:.6} \
         boot={:.6})",
        clocks.0, clocks.1
    );
    assert!(
        (instant - (started.1 + 60.0)).abs() < 10.0,
        "the wake asked for, {instant}, is not 60 s after the start, {}",
        started.1
    );

    // Suspended to memory, with QMP listening first: an event nobody
    // listened for is gone.
    let mut qmp = desktop.machine.monitor().expect("QMP");
    desktop.as_root("systemd-run -q --no-block --on-active=2 systemctl suspend");
    let suspended = qmp
        .awaited("SUSPEND", Timeout::Answer.duration())
        .expect("the machine suspends");
    let woken = qmp
        .awaited("WAKEUP", Timeout::Scenario.duration())
        .expect("the real-time clock wakes the machine");
    println!("{MEASURED} qmp {suspended}");
    println!("{MEASURED} qmp {woken}");
    let (slept, woke) = (stamped(&suspended), stamped(&woken));
    println!(
        "{MEASURED} suspend={slept:.6} wakeup={woke:.6} wakeup-minus-asked={:.3}",
        woke - wall_of_instant
    );
    assert!(
        slept < wall_of_instant,
        "suspended only after the wake was due"
    );
    // Woken by the clock at the instant asked for: not before it, and not
    // by anything later.
    assert!(
        woke > wall_of_instant - 2.0 && woke < wall_of_instant + 20.0,
        "woken at {woke}, the wake asked for at {wall_of_instant}"
    );

    // Back, and the timer ends: the broker's wake spent, the guest's word
    // that it returned, and the timer stopped once its 90 seconds are over.
    desktop.reachable(Timeout::Boot.duration());
    let returned = desktop.line_of(
        "-t systemd-sleep",
        |line| line.contains("returned from sleep"),
        Timeout::Answer.duration(),
    );
    println!(
        "{MEASURED} returned {returned:?} at={:.6}",
        at_of(&returned)
    );
    let due = desktop.line_of(
        "-u atomos-wake",
        |line| line.contains("wake is due"),
        Timeout::Answer.duration(),
    );
    println!("{MEASURED} due {due:?} at={:.6}", at_of(&due));
    for line in desktop
        .journal("-k")
        .lines()
        .filter(|line| line.contains("PM: "))
    {
        println!("{MEASURED} kernel {line}");
    }
    let until = std::time::Instant::now() + Timeout::Scenario.duration();
    loop {
        let timers = desktop.as_ada(&format!("{CALL} Get"));
        if !timers.contains("\"running\"") {
            println!("{MEASURED} ended {timers:?}");
            break;
        }
        assert!(
            std::time::Instant::now() < until,
            "the timer never ended: {timers}"
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the timer's end, the alarm service's Get asked again every half second; the event it should wait on instead: the service's Changed signal on ada's session bus with the timer no longer running, which the test's bus monitor already records, its journal followed over one ssh session"
        )]
        std::thread::sleep(Duration::from_millis(500));
    }
    let ended = desktop.clocks();
    println!("{MEASURED} ended wall={:.6} boot={:.6}", ended.0, ended.1);
    rung_with_the_clocks_closed(desktop);
    for line in desktop
        .journal("_SYSTEMD_USER_UNIT=atomos-clocks-alarms.service")
        .lines()
    {
        println!("{MEASURED} service {line}");
    }
    assert!(ended.1 >= started.1 + 90.0, "ended before its 90 seconds");
}

/// The breakers, each with its control: a transient unit under the
/// service's name, and the service's own program in another unit. What
/// they show is that systemd makes no transient unit of the service's name
/// and that the broker answers no process outside the service's group --
/// not a boundary within the person: a process of theirs may move itself
/// into that group, which their delegated service manager lets it, and is
/// then answered; the boundary is the user (decision 0138).
pub(crate) fn only_the_service_asks(desktop: &Desktop) {
    // The breakers. systemd makes no transient unit of the service's name
    // while its unit is there; another name it makes (the control).
    let refused = desktop
        .as_ada("systemd-run --user -q --unit=atomos-clocks-alarms true 2>&1; echo status=$?");
    assert!(!refused.contains("status=0"), "{refused}");
    let control = desktop.as_ada(
        "systemd-run --user -q --wait --unit=atomos-clocks-alarms-control true 2>&1; echo status=$?",
    );
    assert!(control.contains("status=0"), "{control}");

    // The service's own program in another unit of the same slice is
    // refused by the broker; the unit's own process asking the same was
    // held (the control).
    timer_started(desktop, "fedcba9876543210fedcba9876543210", 600);
    let held = || {
        desktop
            .journal("-u atomos-wake")
            .lines()
            .filter(|line| line.contains("asks to wake the machine at "))
            .count()
    };
    let until = std::time::Instant::now() + Timeout::Answer.duration();
    while held() < 2 {
        assert!(
            std::time::Instant::now() < until,
            "the second wake was not held"
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the wake broker's second `asks to wake the machine at` line, its journal read again over ssh every second; the event it should wait on instead: the line as journald writes it, followed by one `journalctl --follow` over a single ssh session whose output is read until the line"
        )]
        std::thread::sleep(Duration::from_secs(1));
    }
    // What the service itself was held, before it stops and the impostor
    // starts: nothing more is held after.
    let before = held();
    desktop.as_ada(
        "systemctl --user stop atomos-clocks-alarms.service && systemd-run --user -q \
         --unit=impostor --slice=session.slice /usr/lib/atomos/atomos-clocks-alarms",
    );
    let refusal = desktop.line_of(
        "-u atomos-wake",
        // The broker judges a caller by atomos-peer's rules: a process
        // outside the service's unit is admitted by none of them.
        |line| {
            line.contains("a connection is refused: ")
                && line.contains("is admitted by none of the rules")
        },
        Timeout::Answer.duration(),
    );
    println!("{refusal}");
    for line in desktop.journal("-u atomos-wake").lines() {
        println!("{MEASURED} broker {line}");
    }
    assert_eq!(held(), before, "the impostor's wake was held");
    desktop.as_ada("systemctl --user stop impostor.service");
}

#[test]
fn the_notifier_is_the_name_s_owner_as_the_capture_says_it() {
    let watched = "\
        1 bounded busctl[1]: {\"type\":\"signal\",\"sender\":\"org.freedesktop.DBus\",\
        \"member\":\"NameOwnerChanged\",\"payload\":{\"type\":\"sss\",\"data\":\
        [\"de.ts13.atomos.Clocks.Alarms\",\"\",\":1.11\"]}}\n\
        2 bounded busctl[1]: {\"type\":\"method_call\",\"sender\":\":1.11\",\
        \"destination\":\"org.freedesktop.Notifications\",\"member\":\"Notify\"}\n\
        3 bounded busctl[1]: {\"type\":\"method_call\",\"sender\":\":1.12\",\
        \"destination\":\"org.freedesktop.Notifications\",\"member\":\"Notify\"}\n\
        4 bounded busctl[1]: {\"type\":\"method_call\",\"sender\":\":1.11\",\
        \"destination\":\"org.gtk.Notifications\",\"member\":\"Notify\"}\n";
    assert_eq!(
        owner_of(watched, "de.ts13.atomos.Clocks.Alarms").as_deref(),
        Some(":1.11")
    );
    assert_eq!(owner_of(watched, "de.ts13.atomos.Clocks"), None);
    // Its own notification alone: not another sender's, nor one to
    // another destination.
    let notified = notified_by(watched, ":1.11");
    assert_eq!(notified.len(), 1, "{notified:?}");
    assert!(notified[0].starts_with("2 "), "{notified:?}");
}
