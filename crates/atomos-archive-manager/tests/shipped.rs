// SPDX-License-Identifier: GPL-3.0-or-later

//! The reader as the image carries it: the path the Apache side lays the
//! archive reader at is the one the Archive Manager starts it from. The
//! Apache crates depend on none of the GPL's (CONTRIBUTING §11) and write
//! the path again; this holds the two to one another (decision 0139).

use atomos_archive_manager::application::READER;
use atomos_config::schema::desktop::{ARCHIVE_READER, INTERNAL_PROGRAMS};

#[test]
fn the_image_lays_the_reader_where_the_app_starts_it() {
    assert_eq!(ARCHIVE_READER, READER);
    assert!(INTERNAL_PROGRAMS.contains(&READER));
    assert_eq!(READER, "/usr/libexec/atomos/atomos-archive-reader");
}
