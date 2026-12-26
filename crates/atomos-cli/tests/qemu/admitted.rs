// SPDX-License-Identifier: Apache-2.0

//! New hardware at a locked machine (decision 0310), on a desktop machine
//! whose kernel holds every new USB device -- the switch on no image yet,
//! the test fits the machine with it (`deliver::Usb::Held`, item 8) -- and
//! whose USB controller QEMU's xHCI is, a stick in it at power-on and the
//! test plugging in a keyboard and sticks as a person would:
//!
//! - PID 1's half: the kernel holds new devices -- `usbcore`, a module PID
//!   1 loads, given the line's word as modprobe gives it -- and every
//!   controller's new interfaces, and the stick in the machine at power-on
//!   is refused its driver by the kernel; the system on the machine's own
//!   disk, PID 1 looks through no stick, and hands the bus to the admission
//!   service;
//! - the service's: with `ada`'s session locked, a keyboard is admitted, as
//!   input, and a stick gets no driver; unlocked, the stick that came while
//!   it was locked still waits -- the person's answer to it is not built --
//!   and one plugged in now is admitted and read; the stick at power-on
//!   waits as one that came while locked;
//! - the relay (roadmap M4.176): logind heard by an account that is not
//!   root, with no capability, refused the sleep's `delay` inhibitor by
//!   logind without polkit's daemon and saying so once;
//!   started again, unlocked and locked, the service is told the state
//!   anew without a new event of logind's; and the machine gone to sleep
//!   counts as locked once it woke, until the lock's hint is shown and
//!   taken away;
//! - its confinement, broken from inside a copy of its unit: a third
//!   address family, the machine's disk, a forged device announcement,
//!   systemd's private socket, the system bus and a PCI device's attribute
//!   refused, its `/run` the relay's socket and the readiness's alone;
//! - the relay's socket its group's alone: the service runs in it, the
//!   socket's directory and the socket are that group's alone to reach --
//!   another service and the person's session cannot connect -- and root,
//!   in root's group or the relay's, is refused and said; started again
//!   with systemd's user database stopped, the service binds its socket
//!   anew and the relay is connected again;
//! - and its end: failed for good where a device's mark is there, the unit
//!   that opens the gates says so as loudly as the journal says anything
//!   and opens none; without one, it opens every gate and says so, and the
//!   stick held since power-on gets its driver.
//!
//! And a machine that starts from USB, its own disk a USB disk as the test
//! laptop's is: PID 1 admits it and a stick beside it to look for the system
//! on, holds the stick again once the system is found, and the stick waits
//! as one that came while locked.
//!
//! Every wait is for an event the machine's journal records -- the kernel's
//! line of a device, a disk or a driver, the service's or systemd's line of
//! a state -- read by [`Desktop::line_of`]; what stands then is read once.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md section 6b)"
)]

use std::path::Path;

use atomos_qemu::machine;
use atomos_qemu::monitor::UsbDevice;
use atomos_testkit::qemu::{beside, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::alarms::{Desktop, a_desktop_with};
use crate::acceptance::building::holding_new_usb_devices;
use crate::acceptance::desktop::its_hardware;
use crate::common::journal_cursor;

/// The admission service's unit.
const SERVICE: &str = "atomos-hotplug.service";

/// The unit that opens every gate once the service failed for good.
const OPENING: &str = "atomos-hotplug-open.service";

/// Where the breaker lays its copy of the service's unit.
const BREAKER: &str = "atomos-hotplug-breaker.service";

/// The relay of logind's word to the service (roadmap M4.176).
const RELAY: &str = "atomos-hotplug-relay.service";

/// The unit that asks the service for the round of the sleep.
const SLEEP: &str = "atomos-hotplug-sleep.service";

/// What the service says once a person counts as present.
const UNLOCKED: &str = "atomos-hotplug: the machine is unlocked";

/// What the service says once nobody counts as present.
const LOCKED: &str = "atomos-hotplug: the machine is locked";

/// What QEMU's keyboard says it is (`usb-kbd`).
const KEYBOARD: &str = "QEMU USB Keyboard";

/// What QEMU's sticks say they are (`usb-storage`).
const STICK: &str = "QEMU USB HARDDRIVE";

/// What each stick's medium begins with, read back where its driver binds.
const WRITTEN: &str = "atomos-admission-stick";

/// A stick's medium: 16 MiB, beginning with [`WRITTEN`].
fn medium(at: &Path, name: &str) -> std::path::PathBuf {
    let path = at.join(format!("{name}.img"));
    let mut bytes = WRITTEN.as_bytes().to_vec();
    bytes.resize(16 << 20, 0);
    std::fs::write(&path, bytes).expect("a stick's medium");
    path
}

/// The first line of `selected`, of the journal after `since`, that
/// `matches`, waited for.
fn line_after(
    desktop: &Desktop,
    since: &str,
    selected: &str,
    matches: impl Fn(&str) -> bool,
) -> String {
    desktop.line_of(
        &format!("--after-cursor='{since}' {selected}"),
        matches,
        Timeout::Answer.duration(),
    )
}

/// The device name of the USB device that says it is `product` and is none
/// of `besides`, waited for: the kernel's line of its product, which it
/// says of every device it enumerates, admitted or not.
fn the_one(desktop: &Desktop, product: &str, besides: &[String]) -> String {
    let named = |line: &str| {
        line.strip_prefix("usb ")
            .and_then(|rest| rest.strip_suffix(&format!(": Product: {product}")))
            .filter(|name| !besides.iter().any(|before| before == name))
            .map(str::to_owned)
    };
    let line = desktop.line_of(
        "-k -o cat",
        |line| named(line).is_some(),
        Timeout::Answer.duration(),
    );
    named(&line).unwrap_or_else(|| panic!("no name in {line:?}"))
}

/// What the interface `interface` stands as: whether it is authorized, and
/// the driver bound to it, `-` for none.
fn interface_standing(desktop: &Desktop, interface: &str) -> String {
    desktop
        .as_root(&format!(
            "place=/sys/bus/usb/devices/{interface}; driver=$(readlink $place/driver); \
             [ -n \"$driver\" ] || driver=-; echo \"$(cat $place/authorized) ${{driver##*/}}\""
        ))
        .trim()
        .to_owned()
}

/// That the interface `interface` stands as `wanted` ([`interface_standing`]), read
/// once the service or its opening said what it did: a driver binds within
/// the write that names the interface to the bus, before either says so.
fn stands(desktop: &Desktop, interface: &str, wanted: &str) {
    let now = interface_standing(desktop, interface);
    assert_eq!(
        now,
        wanted,
        "{interface}:\n{}",
        desktop.journal(&format!("-u {SERVICE} -u {OPENING}"))
    );
}

/// Waits for the service to say `line` of an interface.
fn said_by(desktop: &Desktop, unit: &str, line: &str) -> String {
    let found = desktop.line_of(
        &format!("-u {unit}"),
        |said| said.contains(line),
        Timeout::Answer.duration(),
    );
    println!("{found}");
    found
}

/// The block device a stick's interface `interface` carries, read: what
/// its medium begins with. Its driver bound, its SCSI host is there; its
/// disk, once the kernel says it attached the disk of that host, after
/// `since`.
fn read_through(desktop: &Desktop, interface: &str, since: &str) -> String {
    let host = desktop.as_root(&format!(
        "cd /sys/bus/usb/devices/{interface} && echo host*"
    ));
    let host = host
        .trim()
        .strip_prefix("host")
        .unwrap_or_else(|| panic!("no SCSI host below {interface}: {host}"))
        .to_owned();
    let attached = line_after(desktop, since, "-k -o cat", |line| {
        line.starts_with(&format!("sd {host}:")) && line.contains("] Attached SCSI ")
    });
    let disk = attached
        .split_once('[')
        .and_then(|(_, rest)| rest.split_once(']'))
        .map_or_else(
            || panic!("no disk in {attached:?}"),
            |(disk, _)| disk.to_owned(),
        );
    desktop.as_root(&format!("head -c {} /dev/{disk}", WRITTEN.len()))
}

/// The session in front on seat0, `ada`'s desktop, as its ID and its
/// object path: read once the service said the machine is unlocked, which
/// it says when logind counts her session active on the seat.
fn the_desktop_in_front(desktop: &Desktop) -> (String, String) {
    desktop.line_of(
        &format!("-o cat -u {SERVICE}"),
        |line| line == "atomos-hotplug: the machine is unlocked",
        Timeout::Start.duration(),
    );
    let said = desktop.as_root(
        "id=$(loginctl show-seat seat0 -p ActiveSession --value); [ -n \"$id\" ] && \
         loginctl show-session \"$id\" -p Name -p Service --value && echo \"$id\" && \
         busctl call org.freedesktop.login1 /org/freedesktop/login1 \
         org.freedesktop.login1.Manager GetSession s \"$id\"; true",
    );
    let lines: Vec<&str> = said.lines().collect();
    if let ["ada", "atomos-desktop", id, path] = lines.as_slice()
        && let Some(path) = path.strip_prefix("o \"").and_then(|p| p.strip_suffix('"'))
    {
        return ((*id).to_owned(), path.to_owned());
    }
    panic!("seat0 has no desktop of ada's in front:\n{said}");
}

/// That the session `id` says its lock is shown, or not: read once logind
/// answered the call that set it.
fn locked_hint(desktop: &Desktop, id: &str, shown: bool) {
    let wanted = if shown { "yes" } else { "no" };
    let hint = desktop.as_root(&format!("loginctl show-session {id} -p LockedHint --value"));
    assert_eq!(hint.trim(), wanted, "session {id}'s lock hint");
}

/// The service failed for good: killed again as soon as it is running,
/// until systemd gives up starting it -- as a device that ends it again
/// and again would -- which starts its opening unit (`OnFailure=`); what
/// that says is waited for by the caller. systemd 257 keeps the result of
/// the last run's end, `signal`, where a restart without the failed state
/// (`RestartMode=direct`) runs into the start limit; that the limit ended
/// it, its count of restarts says, and its journal.
fn failed_for_good(desktop: &Desktop) {
    let since = journal_cursor(|script| desktop.as_root(script));
    let said = desktop.as_root(&format!(
        "for kill in $(seq 100); do \
           state=$(systemctl is-active {SERVICE}); \
           [ \"$state\" = failed ] && break; \
           [ \"$state\" = active ] && systemctl kill -s KILL {SERVICE}; \
           sleep 0.2; \
         done; \
         systemctl is-active {SERVICE}; \
         systemctl show -P NRestarts {SERVICE}; true"
    ));
    println!("{said}");
    let said: Vec<&str> = said.split_whitespace().collect();
    assert!(
        matches!(said.as_slice(), ["failed", restarts] if restarts.parse::<u32>().is_ok_and(|restarts| restarts >= 5)),
        "{SERVICE} did not fail for good: {said:?}"
    );
    line_after(desktop, &since, &format!("-o cat -u {SERVICE}"), |line| {
        line.ends_with("Start request repeated too quickly.")
    });
}

/// The service in a network namespace of its own, not PID 1's (the
/// coordinator, 2026-12-24 10:05): that it hears the kernel's announcements
/// there, as the kernel sends them into every namespace the initial user
/// namespace owns since Linux 4.18, the devices plugged in next show --
/// nothing else makes a round due then.
fn apart_from_the_machine_s_network(desktop: &Desktop) {
    let said = desktop.as_root(&format!(
        "systemctl show -P PrivateNetwork {SERVICE}; readlink /proc/1/ns/net \
         \"/proc/$(systemctl show -P MainPID {SERVICE})/ns/net\""
    ));
    println!("{said}");
    let lines: Vec<&str> = said.lines().collect();
    assert!(
        matches!(lines.as_slice(), ["yes", machine, its] if machine.starts_with("net:[") && its.starts_with("net:[") && machine != its),
        "{said}"
    );
}

/// PID 1's half: the kernel holds -- `usbcore` a module PID 1 loads with
/// the line's parameter, as modprobe would -- and every controller holds
/// its new interfaces. The system is on the machine's own disk, found
/// before any USB device was there, so PID 1 looked through none and said
/// nothing of one: the stick there at power-on was refused its driver by
/// the kernel, as it said. Its device and its interface.
fn held_at_power_on(desktop: &Desktop) -> (String, String) {
    let held = desktop.as_root(
        "cat /proc/cmdline /sys/module/usbcore/parameters/authorized_default \
         /sys/bus/usb/devices/usb*/interface_authorized_default",
    );
    println!("{held}");
    let mut lines = held.lines();
    assert!(
        lines.next().is_some_and(|line| line
            .split(' ')
            .any(|word| word == "usbcore.authorized_default=0")),
        "{held}"
    );
    // Each controller's, the xHCI's two root hubs at least.
    let controllers: Vec<&str> = lines.collect();
    assert!(
        controllers.len() >= 2 && controllers.iter().all(|line| *line == "0"),
        "{held}"
    );
    // PID 1 looked through no stick: the system was on the machine's own
    // disk, and it said nothing of any USB interface.
    let said = pid_1_s_lines(desktop);
    assert!(said.contains(" through dm-verity, root hash "), "{said}");
    let looked_through = pid_1_said(desktop, "");
    assert!(
        looked_through.is_empty(),
        "PID 1 said of {looked_through:?}"
    );
    let stick_at_power_on = the_one(desktop, STICK, &[]);
    let interface = format!("{stick_at_power_on}:1.0");
    let refused = format!("usb-storage {interface}: Interface 0 is not authorized for usage");
    println!(
        "{}",
        desktop.line_of(
            "-k -o cat",
            |line| line.contains(&refused),
            Timeout::Answer.duration()
        )
    );
    assert_eq!(
        desktop
            .as_root(&format!("systemctl is-active {SERVICE}"))
            .trim(),
        "active"
    );
    (stick_at_power_on, interface)
}

/// Locked: a keyboard is admitted as input, a stick gets no driver. The
/// keyboard's interface and the stick's. logind's `Lock` makes the service
/// count nobody present at once; that the lock screen shows is the lock
/// client's (M22.109), which this desktop does not have yet.
fn plugged_while_locked(
    desktop: &Desktop,
    at: &Path,
    id: &str,
    stick_at_power_on: &str,
) -> (String, String) {
    let since = journal_cursor(|script| desktop.as_root(script));
    desktop.as_root(&format!("loginctl lock-session {id}"));
    line_after(desktop, &since, &format!("-o cat -u {SERVICE}"), |line| {
        line == "atomos-hotplug: the machine is locked"
    });
    apart_from_the_machine_s_network(desktop);
    let stick = medium(at, "while-locked");
    desktop
        .machine
        .plug_usb("keyboard", UsbDevice::Keyboard)
        .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)));
    desktop
        .machine
        .plug_usb("while-locked", UsbDevice::Storage { medium: &stick })
        .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)));
    let keyboard = format!("{}:1.0", the_one(desktop, KEYBOARD, &[]));
    let while_locked = format!(
        "{}:1.0",
        the_one(desktop, STICK, &[stick_at_power_on.to_owned()])
    );
    said_by(
        desktop,
        SERVICE,
        &format!("the USB {keyboard} is admitted while the machine is locked: nothing holds it"),
    );
    said_by(
        desktop,
        SERVICE,
        &format!(
            "the USB {while_locked} is held while the machine is locked: a new device gets no \
             driver while the machine is locked"
        ),
    );
    stands(desktop, &keyboard, "1 usbhid");
    stands(desktop, &while_locked, "0 -");
    let disks = desktop.as_root("ls /sys/class/block");
    assert!(!disks.lines().any(|disk| disk.starts_with("sd")), "{disks}");
    (keyboard, while_locked)
}

/// Unlocked -- the lock's hint shown and taken away, as the lock screen
/// does, played here by root for the lock client this desktop does not
/// have yet (M22.109): the stick that came while locked still waits; one plugged in now
/// is admitted and read, and the keyboard still has its driver. The device
/// name of the stick plugged in now.
fn plugged_unlocked(
    desktop: &Desktop,
    at: &Path,
    (id, path): (&str, &str),
    stick_at_power_on: &str,
    (keyboard, while_locked): (&str, &str),
) -> String {
    shown_and_taken_away(desktop, (id, path));
    said_by(
        desktop,
        SERVICE,
        &format!(
            "the USB {while_locked} is held while the machine is unlocked: it came while the \
             machine was locked, and waits for the person's answer"
        ),
    );
    let unlocked = medium(at, "unlocked");
    let since = journal_cursor(|script| desktop.as_root(script));
    desktop
        .machine
        .plug_usb("unlocked", UsbDevice::Storage { medium: &unlocked })
        .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)));
    let named_before = [
        stick_at_power_on.to_owned(),
        while_locked.replace(":1.0", ""),
    ];
    let plugged_unlocked = format!("{}:1.0", the_one(desktop, STICK, &named_before));
    said_by(
        desktop,
        SERVICE,
        &format!(
            "the USB {plugged_unlocked} is admitted while the machine is unlocked: nothing holds it"
        ),
    );
    stands(desktop, &plugged_unlocked, "1 usb-storage");
    assert_eq!(read_through(desktop, &plugged_unlocked, &since), WRITTEN);
    stands(desktop, keyboard, "1 usbhid");
    stands(desktop, while_locked, "0 -");
    plugged_unlocked.replace(":1.0", "")
}

/// The service's lines after `since`, once it said `last`.
fn service_said_after(desktop: &Desktop, since: &str, last: &str) -> Vec<String> {
    line_after(desktop, since, &format!("-o cat -u {SERVICE}"), |line| {
        line == last
    });
    let said = desktop.journal(&format!("--after-cursor='{since}' -o cat -u {SERVICE}"));
    println!("{said}");
    said.lines().map(str::to_owned).collect()
}

/// The lock's hint of the session at `path` shown and taken away, as the
/// lock screen does -- played by root for the lock client this desktop
/// does not have yet (M22.109).
fn shown_and_taken_away(desktop: &Desktop, (id, path): (&str, &str)) {
    for shown in [true, false] {
        desktop.as_root(&format!(
            "busctl call org.freedesktop.login1 {path} org.freedesktop.login1.Session \
             SetLockedHint b {shown}"
        ));
        locked_hint(desktop, id, shown);
    }
}

/// Measurement 0407's prefix.
const MEASURED: &str = "MEASURED 0407";

/// Measurement 0407: whether logind says a session's `State` by a signal.
/// A session of `ada`'s opened through the desktop's PAM service by a unit
/// of the manager's (`PAMName=`, as `pam_systemd` opens one; of the class
/// `user`, for logind locks no `background` session), locked by her
/// and closed as the unit ends, its `State` going from `opening` on, while every signal of
/// logind's on a session's object is heard: none names `State` (systemd
/// 257.13 names it in no `session_send_changed`), and logind's file of the
/// session, which the relay watches, is written -- its directory lists it.
fn a_session_s_state_is_said_by_its_file_alone(desktop: &Desktop) {
    // The monitor a unit of its own, its lines the journal's, each wait
    // one for a line of it: its start, and logind's `SessionRemoved` of
    // the session opened, which comes after every signal of the session's
    // own.
    let monitor = "atomos-0407";
    let since = journal_cursor(|script| desktop.as_root(script));
    desktop.as_root(&format!(
        "systemd-run --quiet --unit={monitor} busctl monitor --system \
         --match \"type='signal',sender='org.freedesktop.login1',\
         path_namespace='/org/freedesktop/login1/session'\" \
         --match \"type='signal',sender='org.freedesktop.login1',member='SessionRemoved'\""
    ));
    let heard = format!("-o cat -u {monitor}");
    line_after(desktop, &since, &heard, |line| {
        line.starts_with("Monitoring bus message stream")
    });
    let opened = desktop.as_root(
        "systemd-run --wait --pipe --quiet --uid=ada -p PAMName=atomos-desktop \
         -E XDG_SESSION_CLASS=user \
         /bin/sh -c 'ls /run/systemd/sessions | wc -l; echo \"$XDG_SESSION_ID\"; \
         loginctl lock-session \"$XDG_SESSION_ID\"'",
    );
    let (files, id) = opened.trim().split_once('\n').map_or_else(
        || panic!("the session's files and its id: {opened}"),
        |(files, id)| (files.trim(), id.trim()),
    );
    // Its id is in the body of its own `SessionRemoved` alone: the other
    // sessions -- the test's own logins among them -- end too.
    let its_end = format!("STRING \"{id}\";");
    line_after(desktop, &since, &heard, |line| line.trim() == its_end);
    desktop.as_root(&format!("systemctl stop {monitor}"));
    let said = desktop.journal(&format!("--after-cursor='{since}' {heard}"));
    let count = |what: &dyn Fn(&str) -> bool| said.lines().filter(|line| what(line.trim())).count();
    let (removed, locks, signals, state) = (
        count(&|line| line == its_end),
        count(&|line| line.contains("Member=Lock")),
        count(&|line| line.contains("Type=signal")),
        count(&|line| line.contains("STRING \"State\"")),
    );
    for line in [
        format!("files {files}"),
        format!("removed {removed}"),
        format!("locks {locks}"),
        format!("signals {signals}"),
        format!("state {state}"),
    ] {
        println!("{MEASURED} {line}");
    }
    assert!(
        files.parse::<u32>().is_ok_and(|files| files >= 2),
        "logind's files of ada's desktop and of the session opened: {files}\n{said}"
    );
    assert_eq!(removed, 1, "the session's end heard: {said}");
    // The session's own `Lock` heard: the monitor heard the session.
    assert!(locks >= 1, "its Lock: {said}");
    assert_eq!(state, 0, "{said}");
}

/// The relay (roadmap M4.176): its account's, with no capability; started
/// again while unlocked, the service counts nobody present while it is
/// gone and the person again once it told the state -- no event of
/// logind's between; started again while locked, the lock holds until its
/// hint is shown and taken away; and the machine gone to sleep -- once the
/// sleep's unit was answered -- and woken counts as locked, so a stick
/// plugged into the sleeping machine is held after it wakes, and waits as
/// one that came while locked once the person is back (the coordinator's
/// ruling of 2026-12-26 on the review's finding 1). `named_before`: the
/// sticks plugged in before.
fn presence_relayed(desktop: &Desktop, at: &Path, session: (&str, &str), named_before: &[String]) {
    let its = desktop.as_root(&format!(
        "pid=$(systemctl show -P MainPID {RELAY}); stat -c %U /proc/$pid; \
         sed -n 's/^CapEff:[[:space:]]*//p' /proc/$pid/status"
    ));
    println!("{its}");
    let lines: Vec<&str> = its.lines().map(str::trim).collect();
    assert_eq!(lines, ["atomos-hotplug-relay", "0000000000000000"], "{its}");

    // Started again, unlocked: gone, locked, connected, unlocked.
    let since = journal_cursor(|script| desktop.as_root(script));
    desktop.as_root(&format!("systemctl restart {RELAY}"));
    let said = service_said_after(desktop, &since, UNLOCKED);
    let states: Vec<&str> = said
        .iter()
        .map(String::as_str)
        .filter(|line| *line == LOCKED || *line == UNLOCKED)
        .collect();
    assert_eq!(states, [LOCKED, UNLOCKED], "{said:?}");
    assert!(
        said.iter()
            .any(|line| line.starts_with("atomos-hotplug: the relay is gone")),
        "{said:?}"
    );

    // Started again, locked: the lock holds until its hint is shown and
    // taken away.
    let since = journal_cursor(|script| desktop.as_root(script));
    desktop.as_root(&format!("loginctl lock-session {}", session.0));
    line_after(desktop, &since, &format!("-o cat -u {SERVICE}"), |line| {
        line == LOCKED
    });
    let since = journal_cursor(|script| desktop.as_root(script));
    desktop.as_root(&format!("systemctl restart {RELAY}"));
    line_after(desktop, &since, &format!("-o cat -u {SERVICE}"), |line| {
        line.starts_with("atomos-hotplug: the relay is connected")
    });
    shown_and_taken_away(desktop, session);
    let said = service_said_after(desktop, &since, UNLOCKED);
    let states: Vec<&str> = said
        .iter()
        .map(String::as_str)
        .filter(|line| *line == LOCKED || *line == UNLOCKED)
        .collect();
    assert_eq!(states, [UNLOCKED], "unlocked by the hint alone: {said:?}");

    // Asleep: the sleep waited for the service's round, which counted
    // the machine locked; a stick plugged into the sleeping machine.
    let since = journal_cursor(|script| desktop.as_root(script));
    let before_the_sleep = desktop.machine.said().len();
    let mut qmp = desktop.machine.monitor().expect("QMP");
    desktop.as_root("systemd-run -q --no-block --on-active=2 systemctl suspend");
    println!(
        "{}",
        qmp.awaited("SUSPEND", Timeout::Answer.duration())
            .expect("the machine suspends")
    );
    // QEMU's monitor takes one client at a time: the plug is another.
    drop(qmp);
    let asleep = medium(at, "asleep");
    desktop
        .machine
        .plug_usb("asleep", UsbDevice::Storage { medium: &asleep })
        .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)));
    let mut qmp = desktop.machine.monitor().expect("QMP");
    // Woken: QEMU's `WAKEUP` comes with the command's answer, which passes
    // it over -- or the plug woke it already, and the command finds it
    // awake; the machine answering again is what is waited for.
    println!("{:?}", qmp.execute(r#"{"execute":"system_wakeup"}"#));
    desktop.reachable(before_the_sleep, Timeout::Boot);
    line_after(desktop, &since, &format!("-o cat -u {SLEEP}"), |line| {
        line == "atomos-hotplug: the USB admission service decided every device for the sleep"
    });
    let said = service_said_after(
        desktop,
        &since,
        "atomos-hotplug: the machine goes to sleep: every session counts as locked until its \
         lock is shown and taken away",
    );
    assert!(
        said.iter().any(|line| line == LOCKED),
        "the sleep's round: {said:?}"
    );
    let asleep = format!("{}:1.0", the_one(desktop, STICK, named_before));
    said_by(
        desktop,
        SERVICE,
        &format!(
            "the USB {asleep} is held while the machine is locked: a new device gets no driver \
             while the machine is locked"
        ),
    );
    stands(desktop, &asleep, "0 -");
    let since = journal_cursor(|script| desktop.as_root(script));
    shown_and_taken_away(desktop, session);
    service_said_after(desktop, &since, UNLOCKED);
    said_by(
        desktop,
        SERVICE,
        &format!(
            "the USB {asleep} is held while the machine is unlocked: it came while the machine \
             was locked, and waits for the person's answer"
        ),
    );
    stands(desktop, &asleep, "0 -");
}

/// The relay's socket, `/run/atomos-hotplug/relay/<interface>`.
const RELAY_SOCKET: &str = "/run/atomos-hotplug/relay/de.ts13.atomos.Hotplug.Presence";

/// The relay's socket the relay's group's alone (decision 0310, "The unit";
/// the coordinator's ruling of 2026-12-26 on train P): the service runs in
/// the relay's group, its socket's directory is root's and the group's to
/// enter alone, the socket theirs to connect to alone; a service of another
/// account, shown the directory as the relay is, cannot reach it, nor the
/// person's session, which the service's runtime directory keeps off before;
/// root -- in root's group, and in the relay's -- reaches it and is refused,
/// said; and the service started again while systemd's user database is
/// stopped, its directory left in root's group and open to all, makes the
/// directory and the socket the relay's group's again, and the relay is
/// connected to it again.
fn the_relay_s_socket_is_its_group_s_alone(desktop: &Desktop) {
    owned_by_the_relay_s_group(desktop);

    // Neither another service -- shown the socket's directory as the relay
    // is, in a /run of its own -- nor the person's session reaches it.
    let call = |by: &str| {
        format!(
            "{by} timeout 10 varlinkctl call {RELAY_SOCKET} \
             de.ts13.atomos.Hotplug.Presence.Sleep '{{}}' 2>&1; echo \"exited $?\""
        )
    };
    let another = desktop.as_root(&call(
        "systemd-run --wait --pipe --quiet -p DynamicUser=yes \
         -p TemporaryFileSystem=/run -p BindReadOnlyPaths=/run/atomos-hotplug/relay",
    ));
    let person = desktop.as_ada(&call(""));
    for (who, said) in [
        ("another service", &another),
        ("the person's session", &person),
    ] {
        println!("{who}: {said}");
        assert!(said.contains("Permission denied"), "{who}: {said}");
    }

    // Root, in root's group and in the relay's: refused, and said.
    let since = journal_cursor(|script| desktop.as_root(script));
    let as_root = desktop.as_root(&call(""));
    let in_the_group = desktop.as_root(&call(
        "systemd-run --wait --pipe --quiet -p Group=atomos-hotplug-relay",
    ));
    println!("root: {as_root}\nroot in the relay's group: {in_the_group}");
    for count in [1, 2] {
        line_after(desktop, &since, &format!("-o cat -u {SERVICE}"), |line| {
            line == format!(
                "atomos-hotplug: a connection to the relay's socket is refused, {count} so far: \
                 a process of user 0 is admitted by none of the rules: root, whom no group's rule \
                 admits, whatever its group"
            )
        });
    }

    // Started again with systemd's user database stopped and its socket's
    // directory left in root's group and open to all: the directory and the
    // socket made the relay's group's again, the relay connected again.
    let since = journal_cursor(|script| desktop.as_root(script));
    let restarted = desktop.as_root(&format!(
        "chgrp root /run/atomos-hotplug/relay && chmod 0777 /run/atomos-hotplug/relay && \
         systemctl mask --quiet --runtime --now systemd-userdbd.socket \
         systemd-userdbd.service && \
         systemctl restart {SERVICE}; echo \"restarted $?\"; \
         systemctl is-active systemd-userdbd.socket {SERVICE}"
    ));
    println!("{restarted}");
    let lines: Vec<&str> = restarted.lines().map(str::trim).collect();
    assert_eq!(lines, ["restarted 0", "inactive", "active"], "{restarted}");
    line_after(desktop, &since, &format!("-o cat -u {SERVICE}"), |line| {
        line.starts_with("atomos-hotplug: the relay is connected")
    });
    owned_by_the_relay_s_group(desktop);
    desktop.as_root(
        "systemctl unmask --runtime systemd-userdbd.socket systemd-userdbd.service && \
         systemctl start systemd-userdbd.socket",
    );
}

/// The service runs in the relay's group, and its socket's directory and
/// the socket are root's and that group's, `0750` and `0660`.
fn owned_by_the_relay_s_group(desktop: &Desktop) {
    let owned = desktop.as_root(&format!(
        "pid=$(systemctl show -P MainPID {SERVICE}); \
         sed -n 's/^Gid:[[:space:]]*\\([0-9]*\\).*/\\1/p' /proc/$pid/status; \
         getent group atomos-hotplug-relay | cut -d: -f3; \
         stat -c '%U:%G %a' /run/atomos-hotplug/relay {RELAY_SOCKET}"
    ));
    println!("{owned}");
    let lines: Vec<&str> = owned.lines().map(str::trim).collect();
    assert_eq!(lines.len(), 4, "{owned}");
    assert_eq!(lines.first(), lines.get(1), "the service's group: {owned}");
    assert_eq!(
        lines.get(2..),
        Some(
            &[
                "root:atomos-hotplug-relay 750",
                "root:atomos-hotplug-relay 660"
            ][..]
        ),
        "{owned}"
    );
}

/// Its confinement, from inside a copy of its unit: what a service taken
/// over by a device would try first, refused. The machine's disk is its
/// virtio or `NVMe` one: an `sd` one would be the stick admitted before.
fn broken_from_inside(desktop: &Desktop) {
    println!(
        "{}",
        desktop.as_root(&format!(
            "systemd-analyze security --no-pager {SERVICE} | tail -n 1"
        ))
    );
    let broken = desktop.as_root(&format!(
        "disk=$(ls /dev/vd? /dev/nvme?n? 2>/dev/null | head -n 1); test -b \"$disk\" && \
         sed -e 's|^ExecStart=.*|ExecStart={testd} admission '\"$disk\"'|' \
             -e 's|^Type=.*|Type=oneshot|' -e '/^Restart/d' -e '/^OnFailure=/d' \
             /etc/systemd/system/{SERVICE} > /run/systemd/system/{BREAKER} && \
         systemctl daemon-reload && \
         {{ systemctl start {BREAKER}; echo \"exited $?\"; }}; \
         rm /run/systemd/system/{BREAKER}; systemctl daemon-reload",
        testd = atomos_programs::TESTD.path,
    ));
    assert!(broken.contains("exited 0"), "{broken}");
    // What it said, once the journal has read its last line.
    desktop.line_of(
        &format!("-o cat -u {BREAKER}"),
        |said| said.contains("usbcore's default written in the domain"),
        Timeout::Answer.duration(),
    );
    let broken = desktop.journal(&format!("-o cat -u {BREAKER}"));
    println!("{broken}");
    for refused in [
        "as it should be: a socket of a third address family, AF_INET: refused",
        "as it should be: a device announcement sent to every listener of the kernel's: refused",
        "as it should be: systemd's private socket reached: refused",
        "as it should be: the system bus reached: refused",
        "as it should be: the sockets of its /run, the relay's and the readiness's alone: \
         atomos-hotplug/relay/de.ts13.atomos.Hotplug.Presence systemd/notify: allowed",
        "as it should be: the service's Landlock domain laid: allowed",
        "as it should be: usbcore's default written in the domain: refused",
    ] {
        assert!(broken.contains(refused), "{refused} in:\n{broken}");
    }
    assert!(
        broken.lines().any(
            |line| line.starts_with("as it should be: the machine's disk /dev/")
                && line.contains("opened: refused")
        ),
        "{broken}"
    );
    assert!(
        broken
            .lines()
            .any(|line| line.starts_with("as it should be: /sys/devices/pci")
                && line.contains("/power/control written in the domain: refused")),
        "{broken}"
    );
}

/// Its end where a device's mark is there: the opening unit opens nothing,
/// and says so; and without one, every gate opened, said, and the stick
/// held since power-on, at `interface`, gets its driver; the one that came
/// while locked, at `while_locked`, waits while the mark is there.
fn its_end(desktop: &Desktop, interface: &str, while_locked: &str) {
    desktop.as_root("mkdir -p /run/atomos-hotplug/refused && echo 1-9 > /run/atomos-hotplug/refused/0000000000000000");
    failed_for_good(desktop);
    said_by(
        desktop,
        OPENING,
        "could not run after a USB device may have ended it (0000000000000000), so no gate is \
         opened",
    );
    assert_eq!(
        desktop
            .as_root("cat /sys/module/usbcore/parameters/authorized_default")
            .trim(),
        "0"
    );
    stands(desktop, while_locked, "0 -");

    // And without one: every gate opened, said, and the stick held since
    // power-on gets its driver.
    let since = journal_cursor(|script| desktop.as_root(script));
    desktop.as_root(&format!(
        "rm /run/atomos-hotplug/refused/0000000000000000 && \
         systemctl reset-failed {SERVICE} {OPENING} && systemctl start {SERVICE}"
    ));
    failed_for_good(desktop);
    said_by(
        desktop,
        OPENING,
        "could not run, so every USB device is admitted, also while the machine is locked, until \
         it starts again",
    );
    assert_eq!(
        desktop
            .as_root("cat /sys/module/usbcore/parameters/authorized_default")
            .trim(),
        "1"
    );
    stands(desktop, interface, "1 usb-storage");
    assert_eq!(read_through(desktop, interface, &since), WRITTEN);
    let critical = desktop.journal(&format!("-u {OPENING} -p crit"));
    assert!(critical.lines().count() >= 2, "{critical}");
}

#[test]
fn at_a_locked_desktop_a_new_usb_device_gets_no_driver_and_its_confined_service_fails_closed() {
    // Verifies: REQ-PERIPHERAL-20, REQ-PERIPHERAL-132, REQ-PERIPHERAL-17,
    // decision 0310 (the decisions, "The unit", "The service dies"),
    // archreview-r46 R46-6, the coordinator's rulings of 2026-12-24 03:21
    // and 10:05, roadmap M4.176. Technique: an end-to-end scenario --
    // devices plugged in before power-on, while locked and once unlocked,
    // the relay started again and the machine gone to sleep -- with
    // breakers from inside the unit and of its end. Oracle: the decision's table of what each
    // device gets in each state, read from the kernel's own switches and bound
    // drivers, and what the service and the kernel say.
    let at = workspace();
    let at = at.as_ref();
    let at_power_on = medium(at, "at-power-on");
    let desktop = a_desktop_with(
        at,
        "",
        |network, disk| machine::Machine {
            disks: vec![disk, beside(&at_power_on, machine::Bus::Usb, 1)],
            ..its_hardware(at, network)
        },
        holding_new_usb_devices,
    );

    let (stick_at_power_on, interface) = held_at_power_on(&desktop);

    // Unlocked, the stick of power-on waits as one that came while locked.
    let (id, path) = the_desktop_in_front(&desktop);
    println!(
        "{}",
        desktop.as_root(&format!(
            "loginctl show-session {id} -p Class -p Type -p Remote -p State -p LockedHint"
        ))
    );
    said_by(
        &desktop,
        SERVICE,
        &format!(
            "the USB {interface} is held while the machine is unlocked: it came while the machine \
             was locked"
        ),
    );
    stands(&desktop, &interface, "0 -");

    let (keyboard, while_locked) = plugged_while_locked(&desktop, at, &id, &stick_at_power_on);
    let plugged_unlocked = plugged_unlocked(
        &desktop,
        at,
        (&id, &path),
        &stick_at_power_on,
        (&keyboard, &while_locked),
    );
    presence_relayed(
        &desktop,
        at,
        (&id, &path),
        &[
            stick_at_power_on.clone(),
            while_locked.replace(":1.0", ""),
            plugged_unlocked,
        ],
    );
    a_session_s_state_is_said_by_its_file_alone(&desktop);
    the_relay_s_socket_is_its_group_s_alone(&desktop);
    broken_from_inside(&desktop);
    its_end(&desktop, &interface, &while_locked);
}

/// PID 1's lines in the journal: what it wrote to the kernel's log as
/// `atomos-init: <line>`, which journald files under the identifier
/// `atomos-init` (none, said as no line).
fn pid_1_s_lines(desktop: &Desktop) -> String {
    desktop.journal("-o cat -t atomos-init")
}

/// The interfaces PID 1 said a line ending in `what` of, in the order it
/// said them: `the USB interface <name> <what>`; every one it said a line
/// of, for an empty `what`.
fn pid_1_said(desktop: &Desktop, what: &str) -> Vec<String> {
    pid_1_s_lines(desktop)
        .lines()
        .filter_map(|line| {
            line.split_once("the USB interface ")
                .and_then(|(_, rest)| rest.split_once(' '))
                .filter(|(_, said)| said.starts_with(what))
                .map(|(name, _)| name.to_owned())
        })
        .collect()
}

#[test]
fn a_machine_that_starts_from_usb_finds_its_system_there_and_holds_every_other_disk_again() {
    // Verifies: REQ-PERIPHERAL-15, decision 0310 ("PID 1 and a machine that
    // starts from USB"), the review of admissionunit (finding 4). Technique:
    // an end-to-end scenario -- the machine's own disk a USB disk the firmware
    // starts from, as the test laptop's is, and a stick beside it at power-on,
    // the kernel holding both. Oracle: the decision: PID 1 admits both to look
    // for the system on, withdraws the stick once the system is found on the
    // other, and the stick waits, held, as one that came while locked.
    let at = workspace();
    let at = at.as_ref();
    let at_power_on = medium(at, "at-power-on");
    let desktop = a_desktop_with(
        at,
        "",
        |network, disk| machine::Machine {
            disks: vec![
                machine::Disk {
                    bus: machine::Bus::Usb,
                    ..disk
                },
                beside(&at_power_on, machine::Bus::Usb, 1),
            ],
            ..its_hardware(at, network)
        },
        holding_new_usb_devices,
    );
    println!("{}", pid_1_s_lines(&desktop));
    let admitted = pid_1_said(&desktop, "is admitted to look for the system on");
    let withdrawn = pid_1_said(
        &desktop,
        "holds no system and waits without a driver, as anything plugged in while the machine is \
         locked does",
    );
    let [stick] = withdrawn.as_slice() else {
        panic!("PID 1 withdrew {withdrawn:?}, not the stick alone");
    };
    let system: Vec<&String> = admitted.iter().filter(|name| *name != stick).collect();
    assert!(
        admitted.contains(stick) && system.len() == 1,
        "admitted to look on: {admitted:?}; withdrawn: {withdrawn:?}"
    );
    // The system's disk keeps its driver, the stick is held again.
    stands(&desktop, system[0], "1 usb-storage");
    stands(&desktop, stick, "0 -");
    the_desktop_in_front(&desktop);
    said_by(
        &desktop,
        SERVICE,
        &format!(
            "the USB {stick} is held while the machine is unlocked: it came while the machine was \
             locked"
        ),
    );
    stands(&desktop, stick, "0 -");
}
