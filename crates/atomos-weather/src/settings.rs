// SPDX-License-Identifier: GPL-3.0-or-later

//! The Weather's settings: the schema's identifier and keys
//! (`data/de.ts13.atomos.Weather.gschema.xml`, ported from GNOME Weather
//! 50.0's `data/org.gnome.Weather.gschema.xml`) and the journal's word on
//! a setting not written.
//!
//! Upstream kept its places as serialised `GWeather` locations, at most ten,
//! matched loosely when read back (F9): here they are identifiers of the
//! table of places, and the place shown last and the view are kept as well
//! (gw#430, gw#231, gw#314). Every key is written the moment it changes
//! (R8.3), but the window's size and whether it is maximized, which the kit
//! writes as the window closes (R23.13); upstream lost those on Ctrl+Q
//! (gw#349).

use atomos_desktop_kit::{journal, window_state};
use atomos_journal::Priority;

/// The schema's identifier: the application's.
pub const SCHEMA: atomos_namespace::ReverseDomainName = atomos_namespace::name!("Weather");

/// The keys of the schema; the window's width, height and maximised state
/// are the kit's ([`atomos_desktop_kit::window_state`]'s `WIDTH`, `HEIGHT`
/// and `MAXIMIZED`).
pub mod keys {
    /// The places kept, each its identifier, the one added last first, `as`.
    pub const PLACES: &str = "places";
    /// Whether the current location is asked for and shown, `b`.
    pub const AUTOMATIC_LOCATION: &str = "automatic-location";
    /// The identifier of the place shown last, empty for the current
    /// location, `s`.
    pub const SHOWN: &str = "shown";
    /// The forecast shown, the enumeration `de.ts13.atomos.Weather.View`,
    /// `hourly` or `daily`: the name of the page the window binds it to.
    pub const VIEW: &str = "view";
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
    use atomos_desktop_kit::window_state;

    use super::{remembered, written};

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
            schema: "de.ts13.atomos.Weather".to_owned(),
            key: window_state::WIDTH,
        }));
        remembered(Ok(()));
    }
}
