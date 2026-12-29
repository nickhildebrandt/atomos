// SPDX-License-Identifier: Apache-2.0

//! The desktop of [`super`]'s trial offline at rest (the brief poolrest;
//! roadmap M19.78; measurement 0577): installed on its pool, its person's
//! session running and no app open, it rests as the pooled server does
//! (`pools::a_pooled_machine_at_rest_…`), and its pool's disk takes no
//! write in a rest in which its journal takes no line.

use atomos_qemu::machine;
use atomos_testkit::qemu::{self, Machines, plain, workspace};
use atomos_testkit::timeout::Timeout;

use super::{
    A_DESKTOP, MARKED_GOOD, NOT_COMPLETE, SAVED_CONFIGURATION, assessed, built_on_trial,
    started_offline,
};
use crate::acceptance::booted::tail;
use crate::acceptance::pooled_rest::its_pool_rests_without_a_write;
use crate::acceptance::vm::{changed_in_its_project, root_logs_in};

/// Verifies: REQ-STORAGE-352, REQ-COMPOSITOR-27. Technique: scenario. Oracle: observation.
#[test]
fn an_installed_desktop_at_rest_writes_nothing_to_its_pool_while_its_journal_takes_no_line() {
    // Measurement 0577, the brief poolrest (speed-r14's finding 2): the
    // desktop of `a_desktop_on_trial_offline_…`, installed on its pool
    // `data`, rests as the pooled server does: its boot assessed good and
    // the test image's follower of its journal stopped, it rests until
    // a rest of `pooled_rest::REST` (ten minutes) in which its journal
    // takes no line and the time is not saved, `pooled_rest::RESTS` (ten)
    // at most, and its pool's disk takes no write in it. Before the
    // coordinator's ruling of 2026-12-31 on roadmap M7.75 the compositor
    // said each output's frames every ten minutes, and no rest took no
    // line.
    let _machines = qemu::declared(Machines::of(
        1,
        super::A_DESKTOP_S_MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    let workspace = workspace();
    let at = workspace.directory("machine");
    let configuration = changed_in_its_project(&at, SAVED_CONFIGURATION, |fixture| {
        format!("{fixture}\n{A_DESKTOP}")
    });
    let _ = built_on_trial(&at, &configuration, (true, false));
    let root = at.join("keys/ssh-root");
    let (machine, port) = started_offline(&at, 0, (false, true));
    let said = plain(&machine.waiting_for(
        &format!("{MARKED_GOOD}, or {NOT_COMPLETE}"),
        Timeout::Boot.duration(),
        |said| assessed(said),
    ));
    assert!(
        said.contains("Reached target graphical.target") && said.contains(MARKED_GOOD),
        "the desktop's boot was not assessed good on graphical.target:\n{}",
        tail(&said)
    );
    root_logs_in(&machine, port, &root);
    its_pool_rests_without_a_write(port, &root, "data");
    drop(machine);
}
