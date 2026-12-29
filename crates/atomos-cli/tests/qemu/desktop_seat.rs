// SPDX-License-Identifier: Apache-2.0

//! A person's session's seat at its compositor's restart (decision 0365,
//! amended 2026-12-28; roadmap M22.109): the control of the session the
//! compositor is started again in is its own alone, and nothing of the
//! control it holds is another program's of hers.

use atomos_testkit::qemu::workspace;
use atomos_testkit::timeout::Timeout;

use crate::acceptance::desktop::{DesktopMachine, a_desktop_machine, until_logged_in};
use crate::acceptance::desktop_lock_record::{
    nothing_of_the_control_is_another_program_s_of_hers,
    the_seat_of_a_restarted_session_is_its_compositor_s_alone,
};

/// Verifies: REQ-LOGIN-170. Technique: scenario. Oracle: specification.
/// The seat at a restart (decision 0365, amended 2026-12-28; roadmap
/// M22.109), the race as a program of the person's runs it, and the
/// control's other methods asked by her: logind's and the bus's answers.
#[test]
fn a_desktop_session_s_seat_at_its_compositor_s_restart_is_the_compositor_s_alone() {
    // On a machine of its own after its first login: a program of ada's
    // kills her compositor and asks for the new session's control the
    // moment logind announces it, and is refused; the compositor, started
    // again, serves. Then nothing of the control it holds -- letting it
    // go, the session's type, its card -- is another program's of hers.
    let at = workspace();
    let DesktopMachine {
        mut machine,
        port,
        key,
        ..
    } = a_desktop_machine(&at).session();
    let root = at.join("keys/ssh-root");
    until_logged_in(&machine, port, &key);
    the_seat_of_a_restarted_session_is_its_compositor_s_alone(&machine, port, (&key, &root));
    nothing_of_the_control_is_another_program_s_of_hers(port, &key);
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}
