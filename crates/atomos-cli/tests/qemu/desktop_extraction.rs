// SPDX-License-Identifier: Apache-2.0

//! The Archive Manager extracting beneath a folder of the person's, under
//! its own unit in her desktop session, which holds the whole baseline,
//! `RestrictSUIDSGID=` among it, as the extraction opens every folder name
//! by name (decision 0114, roadmap M22.845); and its breaker, the unit's
//! confinement laid on a transient unit that runs the test daemon's probe,
//! whose refused `openat2(2)` the machine's judge is told of and wants.
//! Apart from `desktop_session`, which holds the rest of a desktop
//! session's machines, as that file reached its length.

use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines, plain, workspace};

use crate::acceptance;
use crate::acceptance::booted::{it_handed_over, nothing_failed_to_start};
use crate::acceptance::desktop::{DesktopMachine, a_desktop_machine};
use crate::acceptance::extraction::the_archive_manager_extracts_beneath_its_destination_in_her_session;
use crate::acceptance::search::openat2_refused_to_the_test_daemon;

/// Verifies: REQ-PERM-299, REQ-FORMAT-314. Technique: scenario, with its
/// breaker (the unit's confinement laid on a transient unit that asks
/// `openat2(2)`). Oracle: specification -- decision 0114's extraction
/// beneath its destination -- and systemd.exec(5): `RestrictSUIDSGID=`'s
/// rule answers `openat2(2)` `ENOSYS` whole.
#[test]
fn the_archive_manager_extracts_beneath_a_folder_of_its_person_s_under_its_own_unit() {
    // Roadmap M22.845: the Archive Manager's batch under its app unit as
    // the image writes it, its whole baseline, extracts each member's
    // bytes, a set-user-ID member without its bit, refuses a member that
    // climbs out and never writes through a link out; the unit's filter,
    // laid on a transient unit, refuses the probe's openat2 whole.
    let _machines = qemu::declared(Machines::of(1, acceptance::desktop::MEMORY, Display::Vga));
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
    machine.excusing(openat2_refused_to_the_test_daemon());
    the_archive_manager_extracts_beneath_its_destination_in_her_session(port, &key, &root);
    nothing_failed_to_start(&plain(&machine.said()), &machine);
}
