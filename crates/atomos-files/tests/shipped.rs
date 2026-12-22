// SPDX-License-Identifier: GPL-3.0-or-later

//! Files as the image runs it: every name the Apache side writes it under
//! -- the program, its identifier, the thumbnailer's path -- is Files's
//! own. The Apache crates depend on none of the GPL's (CONTRIBUTING §11)
//! and write the names again; this holds the two to one another.

use atomos_config::schema::desktop::{APPS, FILES_THUMBNAILER, INTERNAL_PROGRAMS};
use atomos_files::application::{PROGRAM, THUMBNAILER};

#[test]
fn the_image_names_files_as_files_names_itself() {
    assert!(
        APPS.iter().any(
            |app| app.program == env!("CARGO_PKG_NAME") && app.identifier == PROGRAM.identifier
        ),
        "Files is one of the kit's apps under its own identifier"
    );
    assert_eq!(FILES_THUMBNAILER, THUMBNAILER);
    assert!(INTERNAL_PROGRAMS.contains(&THUMBNAILER));
}
