// SPDX-License-Identifier: Apache-2.0

//! A person's desktop session booted under QEMU whose compositor holds
//! nothing of apps opened and closed twenty times (REQ-COMPOSITOR-10,
//! roadmap M22.636).

use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines, workspace};

use crate::acceptance;
use crate::acceptance::desktop::a_desktop_machine;

/// Verifies: REQ-COMPOSITOR-10, REQ-COMPOSITOR-11. Technique: scenario. Oracle: observation.
#[test]
fn a_desktop_session_s_compositor_holds_nothing_of_apps_opened_and_closed_twenty_times() {
    // Roadmap M22.636: every app of the kit opened in ada's session as a
    // launcher opens it, drawn, and stopped by its unit, twenty times; the
    // compositor's memory, as the kernel accounts it, read after each
    // round: over the rounds after the first it grows by less than a
    // quarter of one window's buffer a round, and none of it is in
    // transparent huge pages; and four rounds more, each keeping one more
    // app open, its buffers held, fail the same judgement -- the control.
    let _machines = qemu::declared(Machines::of(
        1,
        acceptance::desktop::MEMORY,
        Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let desktop = a_desktop_machine(&at).session();
    acceptance::desktop_memory::apps_leave_nothing(
        &desktop.machine,
        desktop.port,
        (&desktop.key, &at.join("keys/ssh-root")),
    );
}
