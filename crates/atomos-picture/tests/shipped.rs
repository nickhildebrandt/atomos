// SPDX-License-Identifier: GPL-3.0-or-later

//! The decode helper as the image carries it: the path the Apache side lays
//! it at is the one the client starts it from. The Apache crates depend on
//! none of the GPL's (CONTRIBUTING §11) and write the path again; this holds
//! the two to one another.

use atomos_config::schema::desktop::{INTERNAL_PROGRAMS, PICTURE_LOADER};
use atomos_picture::client::PROGRAM;

#[test]
fn the_image_lays_the_helper_where_the_client_starts_it() {
    assert_eq!(PICTURE_LOADER, PROGRAM);
    assert!(INTERNAL_PROGRAMS.contains(&PROGRAM));
}
