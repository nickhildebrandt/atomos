// SPDX-License-Identifier: GPL-3.0-or-later

//! Files as the image runs it: the name the one table of programs carries
//! it under -- its identifier -- is Files's own, and the image takes its
//! thumbnailer with it, which Files's model starts with words the
//! thumbnailer's tree reads.

use atomos_files::application::{PROGRAM, THUMBNAILER};
use atomos_files_model::thumbnail::ARGUMENTS;
use atomos_files_thumbnailer::command_line::COMMAND_LINE;
use atomos_programs::{FILES, FILES_THUMBNAILER, desktop};

/// Verifies: REQ-ARG-17. Technique: partition (the one start of the
/// thumbnailer: Files's model's `thumbnail::make`, at the program Files
/// names). Oracle: specification (the thumbnailer's tree reads the words
/// as a command to run).
#[test]
fn the_model_starts_the_thumbnailer_with_words_its_tree_reads() {
    assert!(
        THUMBNAILER.ends_with(&format!("/{}", COMMAND_LINE.root.name)),
        "{THUMBNAILER}"
    );
    atomos_testkit_programs::command_line::started(&COMMAND_LINE, ARGUMENTS)
        .unwrap_or_else(|why| panic!("{why}"));
}

#[test]
fn the_image_names_files_as_files_names_itself() {
    // Requirement: the desktop carries Files under its own identifier, and
    // the thumbnailer Files starts where Files starts it. Technique: the
    // table read against the program's own names. Oracle: Files's
    // `PROGRAM` and `THUMBNAILER`.
    assert_eq!(FILES.package, env!("CARGO_PKG_NAME"));
    assert_eq!(FILES.identifier, Some(PROGRAM.identifier));
    assert!(
        desktop().contains(&&FILES),
        "Files is one of the kit's apps"
    );
    assert_eq!(FILES.needs, [&FILES_THUMBNAILER]);
    assert!(desktop().contains(&&FILES_THUMBNAILER));
    assert_eq!(FILES_THUMBNAILER.path, THUMBNAILER);
}
