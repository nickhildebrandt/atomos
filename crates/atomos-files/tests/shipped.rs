// SPDX-License-Identifier: GPL-3.0-or-later

//! Files as the image runs it: the name the one table of programs carries
//! it under -- its identifier -- is Files's own, and the image takes the
//! decode helper, which makes its thumbnails, with it.

use atomos_files::application::{DECODE_HELPER, PROGRAM};
use atomos_programs::{FILES, PICTURE_LOADER, desktop};

#[test]
fn the_image_names_files_as_files_names_itself() {
    // Requirement: the desktop carries Files under its own identifier, and
    // the decode helper Files starts where Files starts it. Technique: the
    // table read against the program's own names. Oracle: Files's
    // `PROGRAM` and `DECODE_HELPER`.
    assert_eq!(FILES.package, env!("CARGO_PKG_NAME"));
    assert_eq!(FILES.identifier, Some(PROGRAM.identifier));
    assert!(
        desktop().contains(&&FILES),
        "Files is one of the kit's apps"
    );
    assert_eq!(FILES.needs, [&PICTURE_LOADER]);
    assert!(desktop().contains(&&PICTURE_LOADER));
    assert_eq!(PICTURE_LOADER.path, DECODE_HELPER);
}
