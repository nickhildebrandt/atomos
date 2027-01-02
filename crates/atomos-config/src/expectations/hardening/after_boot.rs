// SPDX-License-Identifier: Apache-2.0

//! The units of a desktop that do not run at boot, which the hardening
//! expectations' confinement claims confined but not running: a machine
//! with a desktop opens its one person's session as it starts, until
//! persons have their ways to sign in (`Desktop::opened_at_boot`), and its
//! login screen comes only where that session fails for good, or once a
//! machine starts to its login screen (M22.17), a person's session's own
//! units once the person signed in there.

use super::{CLIPBOARD_HISTORY_UNIT, GREETER_SESSION_UNIT, GREETER_UNIT, SESSION_MANAGER_UNIT};
use crate::schema::Config;

/// The units of a desktop that do not run at boot: where the machine opens
/// its person's session as it starts (`Desktop::opened_at_boot`), the login
/// screen and its compositor, which come only where that session fails for
/// good, and the places units of the other persons; where it starts to its
/// login screen (M22.17), the session manager, the clipboard history and
/// the unit that makes the places of each person's home, which run once a
/// person signed in there. A kiosk's places unit (of a person the sound
/// stack runs for and no desktop names) runs at boot, and is not of these.
/// The hardening expectations' confinement asks none of them running.
pub(super) fn after_boot(config: &Config) -> Vec<String> {
    let Some(desktop) = &config.desktop else {
        return Vec::new();
    };
    let first = if desktop.value.opened_at_boot().is_some() {
        [GREETER_SESSION_UNIT, GREETER_UNIT]
    } else {
        [SESSION_MANAGER_UNIT, CLIPBOARD_HISTORY_UNIT]
    };
    let mut units: Vec<String> = first.map(str::to_owned).into();
    units.extend(
        desktop
            .value
            .users
            .iter()
            .filter(|person| !desktop.value.logs_in(&person.value))
            .map(|person| crate::schema::desktop::places_unit(&person.value)),
    );
    units
}
