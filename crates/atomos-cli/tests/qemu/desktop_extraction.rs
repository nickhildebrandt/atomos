// SPDX-License-Identifier: Apache-2.0

//! The Archive Manager extracting beneath a folder of the person's, under
//! its own unit in her desktop session, which leaves `RestrictSUIDSGID=` out
//! for the `openat2(2)` it extracts with (decision 0114, roadmap M0.512);
//! and its breaker, that directive laid back, whose refusal the machine's
//! judge is told of and wants. Apart from `desktop_session`, which holds the
//! rest of a desktop session's machines, as that file reached its length.

use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines, plain, workspace};

use crate::acceptance;
use crate::acceptance::booted::{it_handed_over, nothing_failed_to_start};
use crate::acceptance::desktop::{DesktopMachine, a_desktop_machine};
use crate::acceptance::extraction::{
    openat2_refused_to_the_archive_manager,
    the_archive_manager_extracts_beneath_its_destination_in_her_session,
};

/// Verifies: REQ-PERM-280. Technique: scenario, with a fault injected (the
/// baseline's `RestrictSUIDSGID=yes` laid back over the image's unit).
/// Oracle: specification -- decision 0114's extraction beneath its
/// destination -- and systemd.exec(5): `RestrictSUIDSGID=`'s rule answers
/// `openat2(2)` `ENOSYS` whole.
#[test]
fn the_archive_manager_extracts_beneath_a_folder_of_its_person_s_under_its_own_unit() {
    // Roadmap M0.512: the Archive Manager's batch under its app unit as the
    // image writes it extracts each member's bytes, a set-user-ID member
    // without its bit, refuses a member that climbs out and never writes
    // through a link out; with RestrictSUIDSGID= laid back over the unit,
    // the same extraction fails with ENOSYS.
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
        told,
    } = a_desktop_machine(&at).session();
    let said = plain(told.said());
    it_handed_over(&said);
    nothing_failed_to_start(&said, &machine);
    let root = at.join("keys/ssh-root");
    machine.excusing(openat2_refused_to_the_archive_manager());
    the_archive_manager_extracts_beneath_its_destination_in_her_session(port, &key, &root);
    nothing_failed_to_start(&plain(&machine.said()), &machine);
}
