// SPDX-License-Identifier: GPL-3.0-or-later

//! The service as the image runs it: every name the Apache side writes it
//! under -- the program's path, the unit, the bus name -- is the service's
//! own. The Apache crates depend on none of the GPL's (CONTRIBUTING §11) and
//! write the names again; this holds the two to one another (decision
//! 0138). The unit's name is held to the broker's on the Apache side.

use atomos_clocks_interface::interface::{CLOCKS, NAME};
use atomos_config::schema::desktop::{ALARMS, ALARMS_BUS_NAME, ALARMS_UNIT, APPS};

#[test]
fn the_image_names_the_service_as_the_service_names_itself() {
    assert_eq!(ALARMS_BUS_NAME, NAME);
    // The Clocks it opens for a ringing alarm, by the name the image
    // starts them under: one of the kit's apps.
    assert_eq!(atomos_config::schema::desktop::CLOCKS, CLOCKS);
    assert!(
        APPS.iter()
            .any(|app| app.identifier == CLOCKS && app.program == "atomos-clocks")
    );
    assert_eq!(
        ALARMS,
        format!("/usr/lib/atomos/{}", env!("CARGO_PKG_NAME"))
    );
    assert_eq!(ALARMS_UNIT, format!("{}.service", env!("CARGO_PKG_NAME")));
}
