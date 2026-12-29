// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `data/org.gnome.clocks.gschema.xml.in`; ported to Rust, one schema
//! without the window's state, every key written as it changes.
//!
//! The Clocks' settings: the schema's identifier and keys
//! (`data/de.ts13.atomos.Clocks.gschema.xml`, ported from GNOME Clocks'
//! `data/org.gnome.clocks.gschema.xml.in`), and the desktop's clock
//! format, which is the desktop's setting and not the app's.
//!
//! Upstream delayed the window's state until the window closed
//! (`settings.delay()`, `apply()` in `close_request`), so a crash lost it
//! (F12). Here every key is written the moment it changes (R8.3); the
//! window's size and whether it is maximized are not the app's to keep but
//! the compositor's, as every window's (decision 0361).

use atomos_clocks_model::clock_face::Format;
use atomos_desktop_kit::settings;
use atomos_journal::Priority;
use atomos_journal::message::desktop::APP_SETTING_NOT_WRITTEN;
use gio::prelude::*;

/// The schema's identifier: the application's, by which the alarm service
/// opens the Clocks for a ringing alarm where no notification server runs.
pub const SCHEMA: atomos_namespace::ReverseDomainName = atomos_clocks_interface::interface::CLOCKS;

/// The keys of the schema.
pub mod keys {
    /// The world clocks, each its place's identifier, `as`.
    pub const WORLD_CLOCKS: &str = "world-clocks";
    /// The face the window shows, an enumeration.
    pub const PANEL: &str = "panel";
}

/// The desktop's interface settings, whose clock format every clock of the
/// desktop follows (upstream read it through the Settings portal, and from
/// this schema where the portal failed).
pub const DESKTOP_INTERFACE: atomos_namespace::ReverseDomainName =
    atomos_namespace::ReverseDomainName::standard(
        atomos_namespace::Standard::Gnome,
        "org.gnome.desktop.interface",
    );

/// The desktop's clock format key, `12h` or `24h`.
pub const CLOCK_FORMAT: &str = "clock-format";

/// The desktop's settings of its clock, where the schema is installed. A
/// desktop without it shows the 24-hour clock, as GNOME's default is.
#[must_use]
pub fn desktop_interface() -> Option<gio::Settings> {
    settings::open(DESKTOP_INTERFACE).ok()
}

/// The clock format `settings` name, the 24-hour clock without them.
#[must_use]
pub fn clock_format(settings: Option<&gio::Settings>) -> Format {
    settings.map_or(Format::TwentyFour, |settings| {
        Format::of_setting(&settings.string(CLOCK_FORMAT))
    })
}

/// Says in the journal a setting that could not be written.
pub fn written(result: Result<(), glib::BoolError>) {
    if let Err(error) = result {
        atomos_journal::say(
            Priority::Warning,
            &APP_SETTING_NOT_WRITTEN,
            format_args!(
                "a setting could not be written: {}",
                atomos_error::said(&error)
            ),
        );
    }
}

#[cfg(test)]
mod tests {
    use atomos_clocks_model::clock_face::Format;

    use super::{clock_format, written};

    #[test]
    fn a_desktop_without_its_settings_shows_the_24_hour_clock() {
        assert_eq!(clock_format(None), Format::TwentyFour);
    }

    #[test]
    fn a_setting_not_written_is_said() {
        written(Err(glib::BoolError::new(
            "the key is not writable",
            file!(),
            "a_setting_not_written_is_said",
            line!(),
        )));
        written(Ok(()));
    }
}
