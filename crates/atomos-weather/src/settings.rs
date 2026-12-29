// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-weather`: `data/org.gnome.Weather.gschema.xml`; the schema's keys ported to Rust,
//! the places identifiers of the table, the place shown and the view kept.
//!
//! The Weather's settings: the schema's identifier and keys
//! (`data/de.ts13.atomos.Weather.gschema.xml`, ported from GNOME
//! Weather's `data/org.gnome.Weather.gschema.xml`) and the journal's word on
//! a setting not written.
//!
//! Upstream kept its places as serialised `GWeather` locations, at most ten,
//! matched loosely when read back (F9): here they are identifiers of the
//! table of places, and the place shown last and the view are kept as well
//! (gw#430, gw#231, gw#314). Every key is written the moment it changes
//! (R8.3). The window's size and whether it is maximized, which upstream
//! lost on Ctrl+Q (gw#349), are not the app's to keep but the
//! compositor's, as every window's (decision 0361).

use atomos_journal::Priority;
use atomos_journal::message::desktop::APP_SETTING_NOT_WRITTEN;

/// The schema's identifier: the application's.
pub const SCHEMA: atomos_namespace::ReverseDomainName = atomos_namespace::name!("Weather");

/// The keys of the schema.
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
    use super::written;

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
