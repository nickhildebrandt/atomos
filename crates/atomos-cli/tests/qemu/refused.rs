// SPDX-License-Identifier: Apache-2.0

//! What `AppArmor` refused a booted machine (roadmap M4.97): the test
//! daemon reads the kernel's own audit records in the journal, accounts for
//! every one of them, reads the kernel's audit status, and names a line a
//! program forged for nothing.

use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines, Transcript, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::atomos_test::image_at_most;
use crate::acceptance::booted::{reported, tail};
use crate::acceptance::login::{MEMORY, a_machine_to_log_in_to, logged_in_as};

/// The claim asked.
const NOTHING_DENIED: &str = "hardening:apparmor/nothing_denied";

/// A record of a refusal, as the kernel prints one, that a program says
/// through syslog.
const FORGED: &str = "audit: type=1400 audit(1.000:99999): apparmor=\"DENIED\" \
                      operation=\"open\" profile=\"forged\" name=\"/etc/shadow\"";

/// The daemon's answer to [`NOTHING_DENIED`] among what it `said`, as its
/// transcript holds it: the last.
fn the_daemon_s_answer(said: &Transcript) -> String {
    reported(said)
        .into_iter()
        .rev()
        .find(|line| line.contains(&format!(" {NOTHING_DENIED} ")))
        .unwrap_or_else(|| panic!("{NOTHING_DENIED} was not answered:\n{}", tail(said)))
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
        first.starts_with(&format!("TESTD ok {NOTHING_DENIED} "))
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
        again.starts_with(&format!("TESTD ok {NOTHING_DENIED} "))
            && again.contains("not the kernel's, and counted for nothing")
            && again.contains("forger through syslog"),
        "{again}"
    );
    drop(machine);
}
