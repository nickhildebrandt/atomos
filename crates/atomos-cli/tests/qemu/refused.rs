// SPDX-License-Identifier: Apache-2.0

//! What any enforcer refused a booted machine (roadmap M4.97, M4.283): the
//! test daemon reads the kernel's own audit records in the journal and
//! systemd's own entries, accounts for every record, reads the kernel's
//! audit status, and names a line a program forged for nothing; the
//! machine's serial line passes over the refusals its test declares.

use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines, Transcript, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::atomos_test::image_at_most;
use crate::acceptance::booted::{reported, tail};
use crate::acceptance::login::{MEMORY, a_machine_to_log_in_to, logged_in_as};

/// The claim asked.
const NOTHING_REFUSED: &str = "hardening:nothing_refused";

/// A record of a refusal, as the kernel prints one, that a program says
/// through syslog.
const FORGED: &str = "audit: type=1400 audit(1.000:99999): apparmor=\"DENIED\" \
                      operation=\"open\" profile=\"forged\" name=\"/etc/shadow\"";

/// The daemon's answer to [`NOTHING_REFUSED`] among what it `said`, as its
/// transcript holds it: the last.
fn the_daemon_s_answer(said: &Transcript) -> String {
    reported(said)
        .into_iter()
        .rev()
        .find(|line| line.contains(&format!(" {NOTHING_REFUSED} ")))
        .unwrap_or_else(|| panic!("{NOTHING_REFUSED} was not answered:\n{}", tail(said)))
        .to_owned()
}

/// Requirement: M4.97 and STD-SEC-38 -- the claim reads the kernel's own
/// records, loses none unseen, and counts a forged line for nothing.
/// Technique: scenario on a booted machine -- the first round's answer, then
/// a refusal's text said by root through syslog and the claim asked again.
/// Oracle: the kernel's audit (every boot has its first record, serial 1,
/// and the kernel answers `AUDIT_GET` to root) and journald's transports (a
/// line said through syslog is of the `syslog` transport, never the
/// kernel's).
#[test]
fn the_daemon_reads_the_kernel_s_records_and_names_a_forged_refusal_for_nothing() {
    // Its gibibyte, which its build's record raises (`on_what_it_needs`):
    // declared at no less than `atomos test` gives an image.
    let _machines = qemu::declared(Machines::of(
        1,
        MEMORY.max(image_at_most()),
        Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let (mut machine, port, _) = a_machine_to_log_in_to(&at);
    let first = the_daemon_s_answer(&machine.transcript());
    assert!(
        first.starts_with(&format!("TESTD ok {NOTHING_REFUSED} "))
            && first.contains("audit record(s) of this boot, serials 1 to ")
            && first.contains("the kernel lost none (audit status: backlog "),
        "{first}"
    );
    let (said, says) = logged_in_as(
        "root",
        port,
        &at.join("keys/ssh-root"),
        &format!("logger -t forger '{FORGED}'"),
    );
    assert!(said, "root could not say the line: {says}");
    let again = the_daemon_s_answer(&machine.ask_again(Timeout::Scenario.duration()));
    assert!(
        again.starts_with(&format!("TESTD ok {NOTHING_REFUSED} "))
            && again.contains("not the kernel's or a mediator's, and counted for nothing")
            && again.contains("forger through syslog"),
        "{again}"
    );
    drop(machine);
}

/// The units root starts whose walls refuse: two whose filters refuse
/// `uname`, with an error and with an end -- systemd's own answer to a call
/// its list denies --, one whose program lies where it may run nothing,
/// and one of root's own service manager's whose filter refuses `uname`
/// with an error, as a person's unit's filter would -- started over the
/// manager's own socket, as a server image runs no session bus for
/// `--wait`, a oneshot whose start ends once `uname` has.
const REFUSING: &str = "systemd-run --wait --quiet --unit=atomos-refused-errno \
                        -p SystemCallFilter=~uname -p SystemCallErrorNumber=EPERM /usr/bin/uname; \
                        systemd-run --wait --quiet --unit=atomos-refused-end \
                        -p SystemCallFilter=~uname /usr/bin/uname; \
                        systemd-run --wait --quiet --unit=atomos-refused-start \
                        -p NoExecPaths=/usr/bin/true /usr/bin/true; \
                        systemctl start user@0.service; \
                        XDG_RUNTIME_DIR=/run/user/0 systemd-run --user --quiet \
                        --unit=atomos-refused-person -p Type=oneshot -p SystemCallFilter=~uname \
                        -p SystemCallErrorNumber=EPERM /usr/bin/uname; true";

/// Requirement: M4.283 and STD-SEC-38 -- a unit's filter's refusal, an
/// error or an end, fails the claim named by its call and program, as does
/// systemd refusing to start a unit's program, and a filter a person's
/// service manager lays is recorded as the system manager's are
/// (denialsall's review, finding 1); the serial line passes over the
/// refusals the test declares and no other. Technique: scenario on a
/// booted machine -- the first round's answer, four units root starts
/// whose walls refuse, then the claim asked again and the machine stopped.
/// Oracle: systemd 257's `SystemCallFilter=` (a denied call ends its
/// process, `SystemCallErrorNumber=` answers an error instead) and
/// `NoExecPaths=` (the program's execution refused, `EACCES`), every filter
/// recorded (`SYSTEMD_LOG_SECCOMP=1` on a test image's command line for
/// PID 1, `systemd.setenv=` for every person's manager, measured
/// 2026-12-29: `code=0x50000` for the error, `0x80000000` for the end).
#[test]
fn a_unit_s_refused_call_and_start_fail_the_claim_and_the_line_passes_what_it_declares() {
    // Its gibibyte, which its build's record raises (`on_what_it_needs`):
    // declared at no less than `atomos test` gives an image.
    let _machines = qemu::declared(Machines::of(
        1,
        MEMORY.max(image_at_most()),
        Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let (mut machine, port, _) = a_machine_to_log_in_to(&at);
    let first = the_daemon_s_answer(&machine.transcript());
    assert!(
        first.starts_with(&format!("TESTD ok {NOTHING_REFUSED} "))
            && first.contains("recorded: kill_process kill_thread trap errno user_notif trace log"),
        "{first}"
    );
    let (said, says) = logged_in_as("root", port, &at.join("keys/ssh-root"), REFUSING);
    assert!(said, "root could not start the units: {says}");
    for wall in ["errno", "kill_process"] {
        machine.excusing(
            atomos_test_world::refusal::Borne::of("/usr/bin/uname", "seccomp", wall, "uname")
                .expect("a declaration of an enforcer's"),
        );
    }
    let again = the_daemon_s_answer(&machine.ask_again(Timeout::Scenario.duration()));
    assert!(
        again.starts_with(&format!("TESTD failed {NOTHING_REFUSED} "))
            && again.contains("refused 4 time(s) in this boot:")
            && again.contains(
                "seccomp system-call filter answering errno:\\n  uname by /usr/bin/uname ("
            )
            && again.contains(
                "seccomp system-call filter answering kill_process:\\n  uname by /usr/bin/uname ("
            )
            && again.contains(
                "systemd start refused with EACCES:\\n  starting /usr/bin/true in \
                 atomos-refused-start.service at the journal's entry of "
            ),
        "{again}"
    );
    drop(machine);
}
