// SPDX-License-Identifier: GPL-3.0-or-later

//! The Archive Manager as the image runs it: the name the one table of
//! programs carries it under -- its identifier -- is its own, and the image
//! takes its archive reader with it.

use atomos_archive_manager::application::{PROGRAM, READER};
use atomos_programs::{ARCHIVE_MANAGER, ARCHIVE_READER, desktop};

#[test]
fn the_image_names_the_archive_manager_as_it_names_itself() {
    // Requirement: the desktop carries the Archive Manager under its own
    // identifier, and the reader it starts where it starts it (decision
    // 0139). Technique: the table read against the program's own names.
    // Oracle: the Archive Manager's `PROGRAM` and `READER`.
    assert_eq!(ARCHIVE_MANAGER.package, env!("CARGO_PKG_NAME"));
    assert_eq!(ARCHIVE_MANAGER.identifier, Some(PROGRAM.identifier));
    assert!(
        desktop().contains(&&ARCHIVE_MANAGER),
        "the Archive Manager is one of the kit's apps"
    );
    assert_eq!(ARCHIVE_MANAGER.needs, [&ARCHIVE_READER]);
    assert!(desktop().contains(&&ARCHIVE_READER));
    assert_eq!(ARCHIVE_READER.path, READER);
}
