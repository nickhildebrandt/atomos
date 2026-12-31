// SPDX-License-Identifier: Apache-2.0

//! The hardware harness's measured workloads on a desktop machine under
//! QEMU (roadmap M22.750, decision 0263): `typing` and `scrolling` each
//! open their scratch by the overview's search, play through uinput, close
//! it and take it away. Liveness only: no energy is judged on a virtual
//! machine.

use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance;
use crate::acceptance::desktop::{DesktopMachine, a_desktop_machine};
use crate::acceptance::desktop_served::served_as_watched;

/// Verifies: M22.750. Technique: scenario. Oracle: the harness's own
/// records and the machine's home after each run.
#[test]
fn the_measured_workloads_type_and_scroll_and_leave_nothing_behind() {
    // Each workload opens its scratch by the overview's search, plays
    // through uinput, closes it and takes it away (acceptance::workloads
    // says how it is read). The session handed out once the claims the
    // machine runs at boot are told, as for the gestures.
    let _machines = qemu::declared(Machines::of(
        1,
        acceptance::desktop::MEMORY,
        Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let DesktopMachine {
        mut machine,
        port,
        key,
        ..
    } = a_desktop_machine(&at).session();
    let _ = served_as_watched(machine.watched());
    acceptance::workloads::the_measured_workloads_open_their_scene_play_and_leave_nothing(
        &machine,
        port,
        (&key, &at.join("keys/ssh-root")),
    );
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}
