// SPDX-License-Identifier: Apache-2.0

//! A folder Files copies, moves or renames on a FAT stick, whole on it once
//! the stick is pulled out after Files said done (REQ-FILE-10), on a
//! desktop with a USB port.

use atomos_testkit::qemu::workspace;

use crate::acceptance::hosted_sound::a_desktop_with_a_usb_port;
use crate::acceptance::removable::a_folder_on_a_fat_stick_is_whole_once_the_stick_is_pulled_after_done;

/// Verifies: REQ-FILE-10. Technique: scenario, fault-injection. Oracle:
/// specification -- the folder whole at its new place on the stick by
/// every file's sha256 and gone from its old place there, a moved one's
/// source gone from the home only where its copy is whole, and the stick's
/// volume sound by atomos's own FAT check.
#[test]
fn a_folder_files_copies_moves_or_renames_on_a_fat_stick_is_whole_once_the_stick_is_pulled_after_done()
 {
    // assurance-r14's finding 5: a folder copied, and one moved, onto a
    // FAT stick by Files' own operations, one renamed on it and one moved
    // by a rename into another of its folders, the stick pulled out the
    // moment the operation says it is done and before any eject, the
    // kernel's own write-back held off meanwhile, then plugged in again.
    let at = workspace();
    let desktop = a_desktop_with_a_usb_port(&at);
    a_folder_on_a_fat_stick_is_whole_once_the_stick_is_pulled_after_done(&desktop, &at);
}
