// SPDX-License-Identifier: GPL-3.0-or-later

//! The Clocks' settings: the schema's identifier and keys
//! (`data/de.ts13.atomos.Clocks.gschema.xml`, ported from GNOME Clocks
//! 51.0's `data/org.gnome.clocks.gschema.xml.in`), and the desktop's clock
//! format, which is the desktop's setting and not the app's.
//!
//! Upstream delayed the window's state until the window closed
//! (`settings.delay()`, `apply()` in `close_request`), so a crash lost it
//! (F12). Here every key is written the moment it changes (R8.3), but the
//! window's size and whether it is maximized, which the kit writes as the
//! window closes, as every app of the desktop keeps them (R23.13).

use atomos_clocks_model::clock_face::Format;
use atomos_desktop_kit::{journal, settings, window_state};
use atomos_journal::Priority;
use gio::prelude::*;

/// The schema's identifier: the application's, by which the alarm service
/// opens the Clocks for a ringing alarm where no notification server runs.
pub const SCHEMA: atomos_namespace::ReverseDomainName = atomos_clocks_interface::interface::CLOCKS;

/// The keys of the schema; the window's width, height and maximised state
/// are the kit's ([`atomos_desktop_kit::window_state`]'s `WIDTH`, `HEIGHT`
/// and `MAXIMIZED`).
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
        journal::failed(Priority::Warning, "a setting could not be written", &error);
    }
}

/// Says in the journal a window whose size cannot be remembered: the
/// window keeps its template's.
pub fn remembered(result: Result<(), window_state::Error>) {
    if let Err(error) = result {
        journal::failed(
            Priority::Warning,
            "the window's size cannot be remembered",
            &error,
        );
    }
}

#[cfg(test)]
mod tests {
    use atomos_clocks_model::clock_face::Format;
    use atomos_desktop_kit::window_state;

    use super::{clock_format, remembered, written};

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

    #[test]
    fn a_window_s_size_not_remembered_is_said() {
        remembered(Err(window_state::Error {
            schema: "de.ts13.atomos.Clocks".to_owned(),
            key: window_state::WIDTH,
        }));
        remembered(Ok(()));
    }
}
