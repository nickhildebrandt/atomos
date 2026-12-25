// SPDX-License-Identifier: Apache-2.0

//! The power service on a desktop session's machine (decision 0202, roadmap
//! M12.50): `atomos-power` started at boot on the socket systemd holds for
//! it, answering anybody's call there, stopped by systemd at once and with
//! status 0, and started again by the next call on the socket -- so that no
//! caller waits and asks again.

use atomos_testkit::qemu::{plain, workspace};

use crate::acceptance::realtime::a_seated_desktop;
use crate::nothing_failed_to_start;

/// The power service's socket, as the claim and the program name it.
const SOCKET: &str = atomos_config::expectations::POWER_SOCKET;

/// A call of `GetState` on the power service's socket, by systemd's own
/// Varlink client.
fn get_state() -> String {
    format!("varlinkctl call {SOCKET} de.ts13.atomos.Power.GetState '{{}}'")
}

/// The value of `property` in what `systemctl show -p` printed.
fn shown_property<'a>(shown: &'a str, property: &str) -> &'a str {
    shown
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{property}=")))
        .unwrap_or_else(|| panic!("no {property} in:\n{shown}"))
}

#[test]
fn a_desktop_session_s_power_service_answers_on_systemd_s_socket_and_is_started_by_it() {
    // Decision 0202, roadmap M12.50, D-20261223-0720-2: booted with every
    // claim held -- `desktop:power/answers` and the unit's
    // `hardening:confined/` and `hardening:running/` among them --, the
    // socket listens and the service runs since boot, as root in a PID
    // namespace of its own; ada, at no privilege, is answered on the
    // socket. Then the breaker of a stop: systemd's SIGTERM ends the service
    // at once, said, with status 0 -- not by SIGKILL after its patience --
    // while the socket keeps listening, and ada's next call starts it again
    // and is answered, a new run of the unit.
    let at = workspace();
    let seated = a_seated_desktop(&at);
    let shown = |unit: &str| {
        seated.as_root(&format!(
            "systemctl show {unit} -p ActiveState -p SubState -p Listen -p InvocationID \
             -p ExecMainCode -p ExecMainStatus -p NRestarts"
        ))
    };
    let socket = shown("atomos-power.socket");
    println!("READ power: the socket\n{socket}");
    // Its service holds it since boot: systemd says a socket whose service
    // is active "running", and an idle one "listening" (systemd.socket(5)).
    assert_eq!(shown_property(&socket, "SubState"), "running", "{socket}");
    assert_eq!(
        shown_property(&socket, "Listen"),
        format!("{SOCKET} (Stream)")
    );
    let service = shown("atomos-power.service");
    println!("READ power: the service at boot\n{service}");
    assert_eq!(shown_property(&service, "SubState"), "running", "{service}");
    assert_eq!(shown_property(&service, "NRestarts"), "0", "{service}");
    let first = shown_property(&service, "InvocationID").to_owned();
    let namespace = seated.as_root(
        "pid=$(systemctl show atomos-power.service -p MainPID --value); \
         readlink /proc/$pid/ns/pid /proc/1/ns/pid; awk '/^NSpid/' /proc/$pid/status",
    );
    println!("READ power: its PID namespace\n{namespace}");
    let lines: Vec<&str> = namespace.lines().collect();
    assert_eq!(lines.len(), 3, "{namespace}");
    assert_ne!(
        lines[0], lines[1],
        "the machine's PID namespace: {namespace}"
    );
    assert!(
        lines[2].ends_with("\t1"),
        "not the first of its own: {namespace}"
    );
    let answered = seated.as_ada(&get_state());
    println!("READ power: ada's call\n{answered}");
    assert!(answered.contains("\"profile\""), "{answered}");

    seated.as_root("systemctl stop atomos-power.service");
    let stopped = shown("atomos-power.service");
    println!("READ power: the service stopped\n{stopped}");
    assert_eq!(
        shown_property(&stopped, "ActiveState"),
        "inactive",
        "{stopped}"
    );
    // Exited of itself (CLD_EXITED, 1) with 0: SIGTERM read and handled.
    assert_eq!(shown_property(&stopped, "ExecMainCode"), "1", "{stopped}");
    assert_eq!(shown_property(&stopped, "ExecMainStatus"), "0", "{stopped}");
    let journal = seated.as_root(&format!(
        "journalctl -b -q --no-pager -o cat -u atomos-power.service --invocation={first}"
    ));
    println!("READ power: the first run's journal\n{journal}");
    assert!(
        journal
            .lines()
            .any(|line| line == "atomos-power: systemd asked it to stop"),
        "{journal}"
    );
    let socket = shown("atomos-power.socket");
    assert_eq!(shown_property(&socket, "SubState"), "listening", "{socket}");

    let again = seated.as_ada(&get_state());
    println!("READ power: ada's call after the stop\n{again}");
    assert!(again.contains("\"profile\""), "{again}");
    let started = shown("atomos-power.service");
    println!("READ power: the service started by the call\n{started}");
    assert_eq!(shown_property(&started, "SubState"), "running", "{started}");
    assert_ne!(shown_property(&started, "InvocationID"), first, "{started}");
    nothing_failed_to_start(&plain(&seated.machine.said()));
}
