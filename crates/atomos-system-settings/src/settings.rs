// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-control-center`: `shell/org.gnome.Settings.gschema.xml`; ported to Rust,
//! its last panel kept and the window's state left to the compositor.
//!
//! The Settings' settings: the schema's identifier and keys
//! (`data/de.ts13.atomos.SystemSettings.gschema.xml`, ported from GNOME
//! Settings' `shell/org.gnome.Settings.gschema.xml`), and the desktop's
//! interface settings, whose clock format the Date & Time page chooses.
//!
//! Upstream keeps the last panel shown and the window's state; the window's
//! size and whether it is maximised are the compositor's to keep, as every
//! window's (decision 0361).

use atomos_journal::Priority;
use atomos_journal::message::desktop::APP_SETTING_NOT_WRITTEN;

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

/// Says to `journal` a panel that could not be kept as the last shown.
pub fn written(result: Result<(), glib::BoolError>, journal: &mut dyn atomos_journal::Journal) {
    if let Err(error) = result {
        journal.say(
            Priority::Warning,
            &APP_SETTING_NOT_WRITTEN,
            format_args!(
                "the last panel could not be kept ({}): {}",
                keys::LAST_PANEL,
                atomos_error::said(&error)
            ),
        );
    }
}

#[cfg(test)]
mod tests {
    use atomos_journal::message::desktop::APP_SETTING_NOT_WRITTEN;
    use atomos_journal::{Priority, Recording};

    use super::written;

    #[test]
    fn a_last_panel_not_written_is_said() {
        let mut journal = Recording::default();
        written(
            Err(glib::BoolError::new(
                "the key is not writable",
                file!(),
                "a_last_panel_not_written_is_said",
                line!(),
            )),
            &mut journal,
        );
        written(Ok(()), &mut journal);
        let said = journal.of(&APP_SETTING_NOT_WRITTEN);
        assert_eq!(journal.entries.len(), 1, "{journal:?}");
        assert_eq!(said[0].priority, Priority::Warning);
        assert!(
            said[0].text.contains("last-panel")
                && said[0].text.ends_with("the key is not writable"),
            "{}",
            said[0].text
        );
    }
}
