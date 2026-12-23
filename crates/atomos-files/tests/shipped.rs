// SPDX-License-Identifier: GPL-3.0-or-later

//! Files as the image runs it: the name the one table of programs carries
//! it under -- its identifier -- is Files's own, and the image takes its
//! thumbnailer with it.

use atomos_files::application::{PROGRAM, THUMBNAILER};
use atomos_programs::{FILES, FILES_THUMBNAILER, desktop};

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
