// SPDX-License-Identifier: Apache-2.0

//! systemd's manager asked on a booted machine through atomos's one client
//! of it (`atomos-systemd-client`, D-20261223-0653), by the test daemon's
//! `service-manager` on the machine: each answer held to what systemd's own
//! tools -- `systemctl`, and `busctl` for a timer's times -- and the
//! kernel's control groups read of the same unit on the same machine.
//!
//! Requirement: the client's calls and typed properties answer as systemd
//! does, and a refusal is its type (the systemdclient brief, its QEMU
//! test). Techniques: a differential oracle -- systemd's own tools beside
//! the client -- over the manager's units of each kind, and the state
//! transitions of a unit of the test's own: started, frozen, thawed, and
//! refused to a caller without privileges.

use std::path::Path;

use atomos_testkit::qemu::workspace;
use atomos_testkit::timeout::Timeout;

use crate::acceptance::login::{a_machine_to_log_in_to, logged_in, logged_in_as};

/// The client on the machine, as the test daemon runs it.
const ASK: &str = "/usr/lib/atomos/atomos-testd service-manager";

/// The test's own unit: a program that sleeps until it is stopped, laid in
/// the manager's runtime directory, gone with the machine.
const PROBE: &str = "atomos-client-probe.service";

/// What `script` says when root runs it, failing with `what` where it
/// fails; printed, so that a run is read back, not only judged.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn root_says(port: u16, root: &Path, script: &str, what: &str) -> String {
    let (ran, said) = logged_in_as("root", port, root, script);
    println!("SERVICE-MANAGER {what}: {script}\n{said}");
    assert!(ran, "{what}: {said}");
    said
}

/// The value of `name=` among `lines`.
fn field_of<'a>(lines: &'a str, name: &str) -> &'a str {
    lines
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{name}=")))
        .unwrap_or_else(|| panic!("no {name} in:\n{lines}"))
}

/// The unit `unit` described by the client, held to `systemctl show` of
/// the same properties -- but for `apart`, which the caller holds to
/// another oracle -- and its object as `GetUnit` answers it to the one the
/// client escapes itself. Answers what the client said.
fn described_alike(port: u16, root: &Path, unit: &str, apart: &[&str]) -> String {
    let ours = root_says(port, root, &format!("{ASK} unit {unit}"), unit);
    assert_eq!(
        field_of(&ours, "Object"),
        field_of(&ours, "Escaped"),
        "the client escapes {unit}'s object otherwise than systemd"
    );
    let mut asked: Vec<&str> = ours
        .lines()
        .filter(|line| !line.starts_with("Object=") && !line.starts_with("Escaped="))
        .filter(|line| {
            !apart
                .iter()
                .any(|name| line.starts_with(&format!("{name}=")))
        })
        .collect();
    let names: Vec<&str> = asked
        .iter()
        .filter_map(|line| line.split_once('=').map(|(name, _)| name))
        .collect();
    let theirs = root_says(
        port,
        root,
        &format!("systemctl show -p {} {unit}", names.join(",")),
        &format!("systemctl's {unit}"),
    );
    let mut shown: Vec<&str> = theirs.lines().collect();
    asked.sort_unstable();
    shown.sort_unstable();
    assert_eq!(
        asked, shown,
        "the client reads {unit} otherwise than systemctl"
    );
    ours
}

#[test]
fn systemd_s_manager_answers_atomos_s_client_as_its_own_tools_read_it() {
    let at = workspace();
    let (mut machine, port, key) = a_machine_to_log_in_to(&at);
    let root = at.join("keys/ssh-root");

    // GetUnit and the Unit interface, a service's own properties beside.
    described_alike(port, &root, "systemd-journald.service", &[]);
    described_alike(port, &root, "init.scope", &[]);

    the_timers_alike(port, &root);
    let probe = a_unit_of_the_test_s_own_started_and_placed(port, &root);
    frozen_and_thawed(port, &root, &probe);
    refused_without_privileges(port, &root, &key);

    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}

/// `ListUnitsByPatterns`: the active timers, as systemctl lists them; and the
/// first one's own properties, its times held to the bus's words.
fn the_timers_alike(port: u16, root: &Path) {
    let ours = root_says(
        port,
        root,
        &format!("{ASK} list active '*.timer'"),
        "the timers",
    );
    let listed = root_says(
        port,
        root,
        "systemctl list-units --state=active --plain --no-legend --no-pager '*.timer'",
        "systemctl's timers",
    );
    let names: Vec<&str> = listed
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    // systemctl sorts what the manager answers in its own order.
    let mut answered: Vec<&str> = ours.lines().collect();
    answered.sort_unstable();
    let mut sorted = names.clone();
    sorted.sort_unstable();
    assert_eq!(answered, sorted);
    let timer = names
        .first()
        .unwrap_or_else(|| panic!("no timer is active:\n{listed}"));
    let described = described_alike(
        port,
        root,
        timer,
        &["NextElapseUSecRealtime", "LastTriggerUSec"],
    );
    // Asked again beside busctl in one login, so that the timer cannot
    // elapse between the two.
    let elapses = root_says(
        port,
        root,
        &format!(
            "{ASK} unit {timer} && busctl get-property org.freedesktop.systemd1 {} \
             org.freedesktop.systemd1.Timer NextElapseUSecRealtime LastTriggerUSec",
            field_of(&described, "Object")
        ),
        "the client's and busctl's times",
    );
    let busctl: Vec<&str> = elapses
        .lines()
        .filter(|line| line.starts_with("t "))
        .collect();
    assert_eq!(
        busctl,
        [
            format!("t {}", field_of(&elapses, "NextElapseUSecRealtime")),
            format!("t {}", field_of(&elapses, "LastTriggerUSec")),
        ]
    );
}

/// `StartUnit` of a unit of the test's own, its job waited for to its end;
/// `GetUnitByPIDFD` of its main process. Answers what the client said of the
/// unit.
fn a_unit_of_the_test_s_own_started_and_placed(port: u16, root: &Path) -> String {
    root_says(
        port,
        root,
        &format!(
            "printf '[Service]\\nExecStart=/usr/bin/sleep infinity\\n' \
             > /run/systemd/system/{PROBE} && systemctl daemon-reload"
        ),
        "the probe laid",
    );
    let started = root_says(
        port,
        root,
        &format!("{ASK} start {PROBE}"),
        "the probe started",
    );
    assert_eq!(started.trim(), "Job=done");
    let active = root_says(
        port,
        root,
        &format!("systemctl is-active {PROBE}"),
        "its state",
    );
    assert_eq!(active.trim(), "active");
    let probe = described_alike(port, root, PROBE, &[]);

    // GetUnitByPIDFD of its main process names it, and its invocation.
    let placed = root_says(
        port,
        root,
        &format!("{ASK} unit-of {}", field_of(&probe, "MainPID")),
        "the probe's process placed",
    );
    let invocation = root_says(
        port,
        root,
        &format!("systemctl show -p InvocationID --value {PROBE}"),
        "its invocation",
    );
    assert_eq!(field_of(&placed, "Id"), PROBE);
    assert_eq!(field_of(&placed, "InvocationID"), invocation.trim());
    assert_eq!(field_of(&placed, "Object"), field_of(&probe, "Object"));
    probe
}

/// `FreezeUnit` and `ThawUnit` of the unit the client described as `probe`,
/// each held to systemctl and to the kernel's control group.
fn frozen_and_thawed(port: u16, root: &Path, probe: &str) {
    let events = format!(
        "/sys/fs/cgroup{}/cgroup.events",
        field_of(probe, "ControlGroup")
    );
    for (asked, state, frozen) in [("freeze", "frozen", "1"), ("thaw", "running", "0")] {
        let said = root_says(port, root, &format!("{ASK} {asked} {PROBE}"), asked);
        assert_eq!(said.trim(), format!("FreezerState={state}"));
        let shown = root_says(
            port,
            root,
            &format!("systemctl show -p FreezerState --value {PROBE}; grep '^frozen ' {events}"),
            &format!("{asked}: systemctl's and the kernel's"),
        );
        assert_eq!(
            shown.lines().collect::<Vec<_>>(),
            [state.to_owned(), format!("frozen {frozen}")]
        );
    }
}

/// A caller without privileges is refused, by the refusal's type, and the
/// unit runs on.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn refused_without_privileges(port: u16, root: &Path, key: &Path) {
    let (ran, refused) = logged_in(port, key, &format!("{ASK} freeze {PROBE}"));
    println!("SERVICE-MANAGER refused to ada:\n{refused}");
    assert!(!ran, "ada froze the probe: {refused}");
    // The system bus's policy refuses her the manager's method before
    // systemd is asked (measured 2026-12-23: "Rejected send message").
    assert!(
        refused.contains("service-manager: access-denied: "),
        "not refused by its type: {refused}"
    );
    let state = root_says(
        port,
        root,
        &format!("systemctl show -p FreezerState --value {PROBE}"),
        "after the refusal",
    );
    assert_eq!(state.trim(), "running");
}

/// Verifies: REQ-ARG-17. Technique: partition -- every question the test
/// asks the client, each as its script writes it after [`ASK`]. Oracle:
/// specification (the words the scripts write; atomos-testd's own tests
/// read the golden by its tree).
#[test]
fn every_question_is_asked_as_held_for_the_daemon_s_tree() {
    let mut starts = Vec::new();
    for (question, asked) in [
        (format!("unit {PROBE}"), "unit"),
        ("list active *.timer".to_owned(), "list"),
        (format!("start {PROBE}"), "start"),
        ("unit-of 812".to_owned(), "unit-of"),
        (format!("freeze {PROBE}"), "freeze"),
        (format!("thaw {PROBE}"), "thaw"),
    ] {
        let line = format!("{ASK} {question}");
        let words: Vec<&str> = line.split(' ').collect();
        let own = crate::testd_words(&words);
        assert_eq!(own[..2], ["service-manager", asked], "{line}");
        starts.push(own);
    }
    crate::held_by_testd("service-manager", &starts);
}
