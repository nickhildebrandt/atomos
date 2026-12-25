// SPDX-License-Identifier: GPL-3.0-or-later

//! The Settings' settings: the schema's identifier and keys
//! (`data/de.ts13.atomos.SystemSettings.gschema.xml`, ported from GNOME
//! Settings' `shell/org.gnome.Settings.gschema.xml`), and the desktop's
//! interface settings, whose clock format the Date & Time page chooses.
//!
//! Upstream keeps the last panel shown and the window's state; the window's
//! size and whether it is maximised are the kit's keys
//! (`atomos_desktop_kit::window_state`), as every app of the desktop keeps
//! them.

use atomos_desktop_kit::{journal, window_state};
use atomos_journal::Priority;

/// The schema's identifier: the application's.
pub const SCHEMA: atomos_namespace::ReverseDomainName = atomos_namespace::name!("SystemSettings");

/// The desktop's interface settings (gsettings-desktop-schemas), whose
/// `clock-format` every clock of the desktop shows the time in.
pub const DESKTOP_INTERFACE: atomos_namespace::ReverseDomainName =
    atomos_namespace::ReverseDomainName::standard(
        atomos_namespace::Standard::Gnome,
        "org.gnome.desktop.interface",
    );

/// The keys.
pub mod keys {
    /// The panel shown last, by its word; empty for none.
    pub const LAST_PANEL: &str = "last-panel";
    /// The desktop's clock format, `24h` or `12h`.
    pub const CLOCK_FORMAT: &str = "clock-format";
}

/// Says in the journal a window whose size cannot be remembered.
pub fn remembered(result: Result<(), window_state::Error>) {
    if let Err(error) = result {
        journal::failed(
            Priority::Warning,
            "the window's size cannot be kept",
            &error,
        );
    }
}

/// Says in the journal a panel that could not be kept as the last shown.
pub fn written(result: Result<(), glib::BoolError>) {
    if let Err(error) = result {
        journal::failed(
            Priority::Warning,
            "the last panel could not be kept",
            &error,
        );
    }
}

#[cfg(test)]
mod tests {
    use atomos_desktop_kit::window_state;

    use super::{SCHEMA, remembered, written};

    #[test]
    fn a_window_s_size_not_remembered_is_said() {
        remembered(Err(window_state::Error {
            schema: SCHEMA.word().to_owned(),
            key: window_state::WIDTH,
        }));
        remembered(Ok(()));
    }

    #[test]
    fn a_last_panel_not_written_is_said() {
        written(Err(glib::BoolError::new(
            "the key is not writable",
            file!(),
            "a_last_panel_not_written_is_said",
            line!(),
        )));
        written(Ok(()));
    }
}
