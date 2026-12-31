// SPDX-License-Identifier: Apache-2.0

//! A client drawing by its own clock where nobody sees it, on the desktop
//! machine (rules R22.29, roadmap M22.827): no frame and no read for what
//! nobody sees ([`acceptance::unseen`]).

use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines, workspace};

use crate::acceptance;
use crate::acceptance::desktop::DesktopMachine;

/// Verifies: R22.29, M22.827 (speed-r12-2, speed-r23-1). Technique:
/// scenario -- a client drawing by its own clock covered, seen in part, on
/// a workspace not shown and minimised. Oracle: specification and
/// observation -- the compositor's attribution of its frames counts no
/// frame and no byte read for a commit nobody sees (the budgets
/// `unseen-frames-per-hidden-commit` and
/// `unseen-bytes-read-per-hidden-commit`), the screen unmoved meanwhile,
/// and the cube's newest pixels once it is seen. Breaker: develop
/// 1e482aeb1c7, where each hidden commit asked for a frame and its
/// buffer was read.
#[test]
fn a_client_drawing_by_its_own_clock_costs_no_frame_and_no_read_where_nobody_sees_it() {
    let _machines = qemu::declared(Machines::of(
        1,
        acceptance::desktop::MEMORY,
        Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let DesktopMachine {
        machine, port, key, ..
    } = acceptance::unseen::a_desktop_machine_with_the_cube_attributed(&at).session();
    acceptance::unseen::a_cube_drawing_by_its_clock_costs_nothing_unseen(
        &machine,
        port,
        (&key, &at.join("keys/ssh-root")),
    );
}
