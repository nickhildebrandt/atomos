// SPDX-License-Identifier: Apache-2.0

//! Every QEMU atomos starts runs under `-sandbox`
//! ([`atomos_qemu::machine::SANDBOX`], roadmap M9.53): read back from the
//! kernel's own account of a held machine's process.

use atomos_qemu::machine;
use atomos_testkit::qemu::{MEMORY, Machine, Machines, declared, described, workspace};

use super::firmware;

/// Verifies: STD-SEC-46.
///
/// Roadmap M9.53, class P.
///
/// Every QEMU
/// that runs a guest runs under `-sandbox` (the owner, 2026-12-17).
/// Technique: a state read back from the kernel; oracle: the kernel's
/// own account of the process (proc(5): `Seccomp: 2` is filter mode,
/// which only an installed filter sets, and a filter an unprivileged
/// process installs needs `no_new_privs`). Asked of a machine held
/// before its first instruction, once QMP answers: QEMU installs its
/// filter as it reads its options, before it makes a device, and the
/// guest's first instruction is never run unfiltered.
#[test]
fn a_machine_s_qemu_runs_under_its_own_system_call_filter() {
    let _machines = declared(Machines::of(1, MEMORY, machine::Display::OF_A_MACHINE));
    let at = workspace();
    let firmware = firmware(&at);
    let machine = Machine::start(
        &firmware,
        &at,
        &machine::Machine {
            start: machine::Start::Held,
            ..described(&at)
        },
    );
    machine.monitor().expect("QEMU answers on its QMP socket");
    let status = std::fs::read_to_string(format!("/proc/{}/status", machine.pid()))
        .expect("QEMU's status is readable by the person who started it");
    // The test's own: a filter QEMU inherited -- a test runner's, a
    // sandbox's -- is no filter of QEMU's.
    let own = std::fs::read_to_string("/proc/self/status").expect("the test's own status");
    let field = |status: &str, name: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .map(str::trim)
            .map(str::to_owned)
    };
    let filters = |status: &str| {
        field(status, "Seccomp_filters:")
            .and_then(|count| count.parse::<u32>().ok())
            .unwrap_or_default()
    };
    drop(machine);
    assert_eq!(field(&status, "Seccomp:").as_deref(), Some("2"), "{status}");
    assert_eq!(
        field(&status, "NoNewPrivs:").as_deref(),
        Some("1"),
        "{status}"
    );
    assert!(
        filters(&status) > filters(&own),
        "QEMU's filters beyond the test's own:\n{status}\n{own}"
    );
}
