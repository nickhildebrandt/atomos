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

use atomos_config::schema::desktop::{ALARMS_BUS_NAME, ALARMS_UNIT};
use atomos_qemu::machine;
use atomos_testkit::qemu::{Machine, asked, booted_from, plain};
use atomos_testkit::timeout::Timeout;

use super::booted::{every_claim_it_makes_about_itself, it_handed_over, tail};
use super::building::{built_with_its_desktop, enrolled_firmware, started_from};
use super::desktop::its_hardware;
use super::kept::with_ssh_forwarded;
use super::login::{BOUNDED_CONFIGURATION, EXAMPLE_KEY, logged_in_as, ssh_as, written_as};
use super::vm::{changed_in_its_project, looked_up_by_nobody};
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
}

impl Drop for Desktop {
    fn drop(&mut self) {
        let _ = self.session.kill();
        let _ = self.session.wait();
    }
}

impl Desktop {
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

    /// Waits until `ada` logs in again, within `patience`: after a resume.
    pub(crate) fn reachable(&self, patience: Duration) {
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
        let out = self
            .ssh_as("ada", &format!("cat {path}"))
            .stdin(Stdio::null())
            .output()
            .expect("ssh runs");
        assert!(
            out.status.success(),
            "{path}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    }

    /// The bytes `script`, run by root, writes on its output, as they are:
    /// a recording piped onto the connection, say.
    pub(crate) fn bytes_as_root(&self, script: &str) -> Vec<u8> {
        let out = self
            .ssh_as("root", script)
            .stdin(Stdio::null())
            .output()
            .expect("ssh runs");
        assert!(
            out.status.success(),
            "root: {script}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    }

    /// `bytes` written to `ada`'s file at `path`.
    pub(crate) fn write_as_ada(&self, path: &str, bytes: &[u8]) {
        written_as("ada", self.port, &self.key, path, bytes);
    }

    /// What `script` says, run by `ada`.
    pub(crate) fn as_ada(&self, script: &str) -> String {
        self.run("ada", script)
    }

    /// What `script` says, run by root.
    pub(crate) fn as_root(&self, script: &str) -> String {
        self.run("root", script)
    }

    /// What `script` says, run by `ada`, while `meanwhile` is done to the
    /// machine from outside -- a card plugged in, say -- once the script
    /// has said `ready` on a line of its own: what the machine did on both
    /// sides of that moment, read by the script, its errors among its
    /// words. The script bounds its own time; the test fails where it
    /// fails, or ends before it is ready.
    pub(crate) fn as_ada_meanwhile(
        &self,
        script: &str,
        ready: &str,
        meanwhile: impl FnOnce(),
    ) -> String {
        use std::io::{BufRead as _, Read as _};
        let mut ssh = self
            .ssh_as("ada", &format!("exec 2>&1\n{script}"))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("ssh runs");
        let mut out = std::io::BufReader::new(ssh.stdout.take().expect("its output"));
        // What ssh itself says -- the script's own errors are among its
        // words -- read once the script ended: a connection refused, say.
        let mut errors = ssh.stderr.take().expect("its errors");
        let mut ssh_said = || {
            let mut said = String::new();
            let _ = errors.read_to_string(&mut said);
            said
        };
        let mut said = String::new();
        loop {
            let mut line = String::new();
            let read = out.read_line(&mut line).expect("its output read");
            said.push_str(&line);
            if line.trim_end() == ready {
                break;
            }
            assert!(
                read > 0,
                "the script ended before it said {ready}:\n{said}\nssh: {}",
                ssh_said()
            );
        }
        // A `meanwhile` that fails ends the script with it.
        if let Err(failed) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(meanwhile)) {
            let _ = ssh.kill();
            let _ = ssh.wait();
            std::panic::resume_unwind(failed);
        }
        out.read_to_string(&mut said).expect("its output read");
        let ended = ssh.wait().expect("ssh ends");
        assert!(
            ended.success(),
            "ada: {script}:\n{said}\nssh: {}",
            ssh_said()
        );
        said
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
}

/// A machine with a desktop session for `ada`, who logs in over SSH with a
/// key the test makes, root by the key its build made; booted with every
/// claim it makes held, and `ada` logged in for as long as the value lives.
/// On the desktop machine's own hardware: a desktop's session opens on a
/// screen, and the claims of it (its session manager running) hold only
/// where there is one.
pub(crate) fn a_desktop_to_log_in_to(at: &Path) -> Desktop {
    a_desktop_with(at, |network| its_hardware(at, network))
}

/// [`a_desktop_to_log_in_to`], on the `hardware` the caller gives -- with
/// no disk yet, its card plugged into the network the test reaches SSH
/// through.
pub(crate) fn a_desktop_with(
    at: &Path,
    hardware: impl Fn(machine::Network) -> machine::Machine,
) -> Desktop {
    let key = at.join("key");
    let made = atomos_testkit::run::command("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "alarms@test", "-f"])
        .arg(&key)
        .status()
        .expect("ssh-keygen runs; the effect stage checks that it is installed");
    assert!(made.success(), "no key was made");
    let public = std::fs::read_to_string(at.join("key.pub")).expect("its public half");
    let configuration = changed_in_its_project(at, BOUNDED_CONFIGURATION, |fixture| {
        format!(
            "{}\ndesktop:\n  users: [ada]\n",
            edited(&fixture, EXAMPLE_KEY, public.trim())
        )
    });
    looked_up_by_nobody(at);
    built_with_its_desktop(at, &configuration.display().to_string());
    let (machine, port) = with_ssh_forwarded(|network| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), at),
            at,
            &machine::Machine {
                disks: vec![booted_from(&started_from(at))],
                ports: vec![asked(at)],
                ..hardware(network)
            },
        )
    });
    let said = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration()));
    it_handed_over(&said);
    every_claim_it_makes_about_itself(&said, &[], 20);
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
    let session = atomos_testkit::run::command("ssh")
        .args(["-q", "-n", "-i"])
        .arg(&key)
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
        .expect("ssh runs");
    let desktop = Desktop {
        machine,
        port,
        key,
        root: at.join("keys/ssh-root"),
        session,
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
    desktop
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
/// session starts with every other app of the kit.
fn clocks() -> String {
    atomos_peer::unit::app_unit(atomos_config::schema::desktop::CLOCKS)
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

/// The Clocks closed, as a person closes them -- stopped, which no restart
/// of the session's follows -- and the person's bus watched for the
/// notification a timer rings with: the alarm service stopped first, so
/// that the name it takes when the timer starts it is in the capture, and
/// the watch known to see the bus before anything is asked.
fn clocks_closed_and_bus_watched(desktop: &Desktop) {
    desktop.as_ada(&format!(
        "systemctl --user stop '{}' {ALARMS_UNIT} && systemd-run --user -q --unit={WATCHED} \
         busctl --user monitor --json=short",
        clocks()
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
    let owner = owner_of(&watched, ALARMS_BUS_NAME).unwrap_or_else(|| {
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
        // The broker judges a caller by atomos-peer since the location's
        // grants (bf8aeec82): a process outside the service's unit is in
        // none of the units that may ask.
        |line| {
            line.contains("a connection is refused: ")
                && line.contains("is in none of the units that may ask")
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
