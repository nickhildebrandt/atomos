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
//! - under its own `AppArmor` profile, enforced, the kernel refusing it
//!   nothing;
//! - its confinement, broken from inside a copy of its unit: a third
//!   address family, the machine's disk, a forged device announcement,
//!   systemd's private socket and a PCI device's attribute refused;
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
//! And a machine with no USB controller, which never loads `usbcore`: the
//! service waits there, confined and under its `AppArmor` profile, and no
//! unit failed; a copy of its unit naming the bus's probe as a path that
//! must be there fails as it is set up.
//!
//! Every wait is for an event the machine's journal records -- the kernel's
//! line of a device, a disk or a driver, the service's or systemd's line of
//! a state -- read by [`Desktop::line_of`]; what stands then is read once.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md section 6b)"
)]

use std::path::Path;

use atomos_config::schema::Target;
use atomos_journal::message::hotplug::{USB_SERVICE_UNCONFINED, USB_STATE_SEEN};
use atomos_qemu::machine;
use atomos_qemu::monitor::UsbDevice;
use atomos_testkit::qemu::{beside, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::alarms::{Desktop, a_desktop_fitted};
use crate::acceptance::building::holding_new_usb_devices;
use crate::acceptance::desktop::its_hardware;

/// The admission service's unit.
const SERVICE: &str = "atomos-hotplug.service";

/// The unit that opens every gate once the service failed for good.
const OPENING: &str = "atomos-hotplug-open.service";

/// Where the breaker lays its copy of the service's unit.
const BREAKER: &str = "atomos-hotplug-breaker.service";

/// What QEMU's keyboard says it is (`usb-kbd`).
const KEYBOARD: &str = "QEMU USB Keyboard";

/// What QEMU's sticks say they are (`usb-storage`).
const STICK: &str = "QEMU USB HARDDRIVE";

/// What each stick's medium begins with, read back where its driver binds.
const WRITTEN: &str = "atomos-admission-stick";

/// A stick's medium: 16 MiB, beginning with [`WRITTEN`].
fn stick_medium(at: &Path, name: &str) -> std::path::PathBuf {
    let path = at.join(format!("{name}.img"));
    let mut bytes = WRITTEN.as_bytes().to_vec();
    bytes.resize(16 << 20, 0);
    std::fs::write(&path, bytes).expect("a stick's medium");
    path
}

/// Where the boot's journal stands now: its last entry's cursor, for
/// [`line_after`].
fn journal_cursor(desktop: &Desktop) -> String {
    desktop
        .as_root("journalctl -b -n 1 -o export | sed -n 's/^__CURSOR=//p'")
        .trim()
        .to_owned()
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

/// That the interface `interface` stands as `wanted`
/// ([`interface_standing`]), read once the service or its opening said what
/// it did: a driver binds within the write that names the interface to the
/// bus, before either says so.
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
fn unit_line(desktop: &Desktop, unit: &str, line: &str) -> String {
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
fn stick_read_through(desktop: &Desktop, interface: &str, since: &str) -> String {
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

/// The service's own lines, each as it wrote it.
fn service_lines() -> String {
    format!("-o cat -u {SERVICE}")
}

/// `name`'s entries as the service writes them: on its standard error,
/// journald's stream, as text under the catalogue's name -- its own `/run`
/// holds no socket of journald's for the entry's fields
/// (`atomos_journal::system`) -- so a line is matched by that name
/// (decision 0256: a test matches an identity, never prose).
fn catalogued(name: &str) -> String {
    format!("[{name}] ")
}

/// The service's line that says it sees the machine `state` -- `locked` or
/// `unlocked` --, the word it writes after the catalogue's name.
fn state_seen(state: &str) -> String {
    format!("{}the machine is {state}", catalogued(USB_STATE_SEEN.id))
}

/// The session in front on seat0, `ada`'s desktop, as its ID and its
/// object path: read once the service said the machine is unlocked, which
/// it says when logind counts her session active on the seat.
fn the_desktop_in_front(desktop: &Desktop) -> (String, String) {
    desktop.line_of(
        &service_lines(),
        |line| line == state_seen("unlocked"),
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
    let since = journal_cursor(desktop);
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
    let since = journal_cursor(desktop);
    desktop.as_root(&format!("loginctl lock-session {id}"));
    line_after(desktop, &since, &service_lines(), |line| {
        line == state_seen("locked")
    });
    apart_from_the_machine_s_network(desktop);
    let stick = stick_medium(at, "while-locked");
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
    unit_line(
        desktop,
        SERVICE,
        &format!("the USB {keyboard} is admitted while the machine is locked: nothing holds it"),
    );
    unit_line(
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
/// is admitted and read, and the keyboard still has its driver.
fn plugged_unlocked(
    desktop: &Desktop,
    at: &Path,
    (id, path): (&str, &str),
    stick_at_power_on: &str,
    (keyboard, while_locked): (&str, &str),
) {
    for shown in [true, false] {
        desktop.as_root(&format!(
            "busctl call org.freedesktop.login1 {path} org.freedesktop.login1.Session \
             SetLockedHint b {shown}"
        ));
        locked_hint(desktop, id, shown);
    }
    unit_line(
        desktop,
        SERVICE,
        &format!(
            "the USB {while_locked} is held while the machine is unlocked: it came while the \
             machine was locked, and waits for the person's answer"
        ),
    );
    let unlocked = stick_medium(at, "unlocked");
    let since = journal_cursor(desktop);
    desktop
        .machine
        .plug_usb("unlocked", UsbDevice::Storage { medium: &unlocked })
        .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)));
    let named_before = [
        stick_at_power_on.to_owned(),
        while_locked.replace(":1.0", ""),
    ];
    let plugged_unlocked = format!("{}:1.0", the_one(desktop, STICK, &named_before));
    unit_line(
        desktop,
        SERVICE,
        &format!(
            "the USB {plugged_unlocked} is admitted while the machine is unlocked: nothing holds it"
        ),
    );
    stands(desktop, &plugged_unlocked, "1 usb-storage");
    assert_eq!(
        stick_read_through(desktop, &plugged_unlocked, &since),
        WRITTEN
    );
    stands(desktop, keyboard, "1 usbhid");
    stands(desktop, while_locked, "0 -");
}

/// Its confinement, from inside a copy of its unit: what a service taken
/// over by a device would try first, refused. The machine's disk is its
/// virtio or `NVMe` one: an `sd` one would be the stick admitted before.
/// The copy runs the test's daemon under the unit's walls and the
/// service's Landlock domain, without its `AppArmor` profile, which lets no
/// program run but the service's: that the profile holds the service is
/// [`under_its_profile`]'s and the claims' to show
/// (`hardening:apparmor/enforced/atomos-hotplug`).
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
             -e '/^AppArmorProfile=/d' \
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
        "as it should be: the sockets of its /run, the system bus's and the readiness's alone: \
         dbus/system_bus_socket systemd/notify: allowed",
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

/// That the service runs under its own `AppArmor` profile, enforced, and
/// that the kernel refused neither unit anything under theirs
/// (D-20261230-0038-3): its main process's label, and [`nothing_denied`].
fn under_its_profile(desktop: &Desktop) {
    let label = desktop.as_root(&format!(
        "cat /proc/$(systemctl show -P MainPID {SERVICE})/attr/apparmor/current"
    ));
    assert_eq!(label.trim(), "atomos-hotplug (enforce)", "{label}");
    nothing_denied(desktop);
}

/// That the kernel recorded no refusal, `apparmor="DENIED"`, under the
/// service's profile or its opening's: what either does is all its
/// manifest says.
fn nothing_denied(desktop: &Desktop) {
    let denied = desktop.as_root(
        "journalctl -b -q --no-pager -o cat | grep -F 'apparmor=\"DENIED\"' | \
         grep -F 'profile=\"atomos-hotplug'; true",
    );
    assert!(denied.trim().is_empty(), "{denied}");
}

/// Its end where a device's mark is there: the opening unit opens nothing,
/// and says so; and without one, every gate opened, said, and the stick
/// held since power-on, at `interface`, gets its driver; the one that came
/// while locked, at `while_locked`, waits while the mark is there.
fn its_end(desktop: &Desktop, interface: &str, while_locked: &str) {
    desktop.as_root("mkdir -p /run/atomos-hotplug/refused && echo 1-9 > /run/atomos-hotplug/refused/0000000000000000");
    failed_for_good(desktop);
    unit_line(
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
    let since = journal_cursor(desktop);
    desktop.as_root(&format!(
        "rm /run/atomos-hotplug/refused/0000000000000000 && \
         systemctl reset-failed {SERVICE} {OPENING} && systemctl start {SERVICE}"
    ));
    failed_for_good(desktop);
    unit_line(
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
    assert_eq!(stick_read_through(desktop, interface, &since), WRITTEN);
    let critical = desktop.journal(&format!("-u {OPENING} -p crit"));
    assert!(critical.lines().count() >= 2, "{critical}");
    nothing_denied(desktop);
}

#[test]
fn at_a_locked_desktop_a_new_usb_device_gets_no_driver_and_its_confined_service_fails_closed() {
    // Verifies: REQ-PERIPHERAL-20, decision 0310 (the decisions, "The unit",
    // "The service dies"), archreview-r46 R46-6, the coordinator's ruling of
    // 2026-12-24 03:21. Technique: an end-to-end scenario -- devices plugged in
    // before power-on, while locked and once unlocked -- with breakers from
    // inside the unit and of its end. Oracle: the decision's table of what each
    // device gets in each state, read from the kernel's own switches and bound
    // drivers, and what the service and the kernel say.
    let at = workspace();
    let at = at.as_ref();
    let at_power_on = stick_medium(at, "at-power-on");
    let (mut desktop, _) = a_desktop_fitted(
        at,
        "",
        "",
        |network, disk| machine::Machine {
            disks: vec![disk, beside(&at_power_on, machine::Bus::Usb, 1)],
            ..its_hardware(at, network)
        },
        holding_new_usb_devices,
        &[],
        Target::Vm,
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
    unit_line(
        &desktop,
        SERVICE,
        &format!(
            "the USB {interface} is held while the machine is unlocked: it came while the machine \
             was locked"
        ),
    );
    stands(&desktop, &interface, "0 -");

    let (keyboard, while_locked) = plugged_while_locked(&desktop, at, &id, &stick_at_power_on);
    plugged_unlocked(
        &desktop,
        at,
        (&id, &path),
        &stick_at_power_on,
        (&keyboard, &while_locked),
    );
    under_its_profile(&desktop);
    // The breaker asks for a socket of a third address family from inside
    // the unit, which its filter refuses: provoked on purpose, and excused.
    desktop.machine.excusing(
        atomos_test_world::refusal::Borne::of(
            atomos_programs::TESTD.path,
            "seccomp",
            "errno",
            "socket",
        )
        .expect("a declaration of an enforcer's"),
    );
    broken_from_inside(&desktop);
    its_end(&desktop, &interface, &while_locked);
}

/// The service where the machine has no USB controller: `usbcore` never
/// loaded, so the bus's switches are not there. It is active, started
/// once, confined -- it said nothing of running unconfined -- and under its
/// profile; its opening did not run, and no unit failed.
fn idle_without_a_bus(desktop: &Desktop) {
    let said = desktop.as_root(&format!(
        "cat /proc/cmdline; test -e /sys/bus/usb/drivers_probe; echo \"probe $?\"; \
         systemctl is-active {SERVICE} {OPENING}; systemctl show -P NRestarts {SERVICE}; \
         systemctl list-units --failed --plain --no-legend; true"
    ));
    println!("{said}");
    let lines: Vec<&str> = said.lines().collect();
    assert!(
        matches!(
            lines.as_slice(),
            [line, "probe 1", "active", "inactive", "0"]
                if line.split(' ').any(|word| word == "usbcore.authorized_default=0")
        ),
        "{said}"
    );
    let said = desktop.journal(&format!("-u {SERVICE}"));
    assert!(
        !said.contains(&catalogued(USB_SERVICE_UNCONFINED.id)),
        "{said}"
    );
    under_its_profile(desktop);
}

/// The breaker: a copy of the service's unit that names the bus's probe as
/// a path that must be there, as the unit did before, fails as systemd sets
/// it up (`226/NAMESPACE`) on this machine; taken away again, failed state
/// and all. `systemctl`'s own words of the failed job are left out: its
/// exit and the unit's status say it.
fn the_probe_named_bare_fails(desktop: &Desktop) {
    let broken = desktop.as_root(&format!(
        "sed -e 's| -/sys/bus/usb/drivers_probe| /sys/bus/usb/drivers_probe|' \
             -e '/^Restart/d' -e '/^OnFailure=/d' \
             /etc/systemd/system/{SERVICE} > /run/systemd/system/{BREAKER} && \
         grep '^ReadWritePaths=' /run/systemd/system/{BREAKER} && \
         systemctl daemon-reload && \
         {{ systemctl start {BREAKER} 2>/dev/null; echo \"exited $?\"; }}; \
         systemctl show -P ExecMainStatus {BREAKER}; \
         systemctl reset-failed {BREAKER}; rm /run/systemd/system/{BREAKER}; \
         systemctl daemon-reload"
    ));
    println!("{broken}");
    let lines: Vec<&str> = broken.lines().collect();
    assert!(
        matches!(
            lines.as_slice(),
            [paths, exited, "226"]
                if *paths == "ReadWritePaths=/sys/devices /sys/bus/usb/drivers_probe"
                    && *exited != "exited 0"
        ),
        "{broken}"
    );
}

#[test]
fn a_machine_without_a_usb_controller_keeps_its_admission_service_idle_and_no_unit_failed() {
    // Verifies: REQ-PERIPHERAL-20, decision 0310 ("a controller that comes
    // later"), attack-r27's second finding, D-20261230-0038-3. Technique:
    // boundary -- a machine whose kernel holds new USB devices and that has
    // no USB controller, so `usbcore` is never loaded; with a breaker, the
    // probe named as a path that must be there. Oracle: the decision: the
    // service starts, confined and under its profile, and waits; nothing
    // failed; the breaker's copy fails as systemd sets it up.
    let at = workspace();
    let at = at.as_ref();
    let (desktop, _) = a_desktop_fitted(
        at,
        "",
        "",
        |network, disk| machine::Machine {
            disks: vec![disk],
            ..its_hardware(at, network)
        },
        holding_new_usb_devices,
        &[],
        Target::Vm,
    );
    // Its first round said what it sees.
    desktop.line_of(
        &service_lines(),
        |line| line.starts_with(&catalogued(USB_STATE_SEEN.id)),
        Timeout::Start.duration(),
    );
    idle_without_a_bus(&desktop);
    the_probe_named_bare_fails(&desktop);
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
    let at_power_on = stick_medium(at, "at-power-on");
    let (desktop, _) = a_desktop_fitted(
        at,
        "",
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
        &[],
        Target::Vm,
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
    unit_line(
        &desktop,
        SERVICE,
        &format!(
            "the USB {stick} is held while the machine is unlocked: it came while the machine was \
             locked"
        ),
    );
    stands(&desktop, stick, "0 -");
}
