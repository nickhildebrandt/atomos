// SPDX-License-Identifier: GPL-3.0-or-later

//! The service as the image runs it: every name the Apache side writes it
//! under -- the program's path, the unit, the bus name -- is the service's
//! own. The Apache crates write the names again, so that no program of
//! theirs is conveyed under the GPL for a name (CONTRIBUTING §11); this
//! holds the two to one another (decision 0138). The unit's name is the
//! wake interface's, which both sides link.

use atomos_clocks_interface::interface::{CLOCKS, NAME};
use atomos_config::schema::desktop::ALARMS_BUS_NAME;

#[test]
fn the_image_names_the_service_as_the_service_names_itself() {
    assert_eq!(ALARMS_BUS_NAME, NAME);
    // The Clocks it opens for a ringing alarm, by the name the image
    // starts them under: one of the kit's apps.
    assert_eq!(atomos_config::schema::desktop::CLOCKS, CLOCKS);
    assert_eq!(atomos_programs::CLOCKS.identifier, Some(CLOCKS));
    // The service is the Clocks' need, laid where the Clocks are, by its
    // name (atomos's one table of programs).
    assert!(
        atomos_programs::CLOCKS
            .needs
            .iter()
            .any(|need| need.name == env!("CARGO_PKG_NAME"))
    );
    assert_eq!(
        atomos_wake_interface::SERVICE,
        format!("{}.service", env!("CARGO_PKG_NAME"))
    );
}
