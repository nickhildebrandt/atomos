// SPDX-License-Identifier: GPL-3.0-or-later

//! The Archive Manager as the image runs it: the name the one table of
//! programs carries it under -- its identifier -- is its own, and the image
//! takes its archive reader with it, which its engine starts with words
//! the reader's tree reads.

use atomos_archive_manager::application::{PROGRAM, READER};
use atomos_archive_manager_model::reading::ARGUMENTS;
use atomos_archive_reader::command_line::COMMAND_LINE;
use atomos_programs::{ARCHIVE_MANAGER, ARCHIVE_READER, desktop};

/// Verifies: REQ-ARG-17. Technique: partition (the one start of the
/// reader: the engine's, at the program the Archive Manager names).
/// Oracle: specification (the reader's tree reads the words as a command
/// to run).
#[test]
fn the_engine_starts_the_reader_with_words_its_tree_reads() {
    assert!(
        READER.ends_with(&format!("/{}", COMMAND_LINE.root.name)),
        "{READER}"
    );
    atomos_testkit_programs::command_line::started(&COMMAND_LINE, ARGUMENTS)
        .unwrap_or_else(|why| panic!("{why}"));
}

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
