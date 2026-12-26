// SPDX-License-Identifier: GPL-3.0-or-later

//! The Camera's settings: the schema's identifier and keys
//! (`data/de.ts13.atomos.Camera.gschema.xml`, ported from GNOME Camera's
//! `data/org.gnome.Snapshot.gschema.xml.in`).
//!
//! The capture mode is bound to the window's mode toggles; the last camera
//! is written as a camera is chosen, so that the next start opens it again.
//! The rest are the person's, changed in the preferences, the countdown's
//! menu and the primary menu, and read where they are used. The window's
//! size and whether it is maximised are the compositor's to keep, not the
//! app's (decision 0361).

use atomos_journal::message::desktop::APP_SETTING_NOT_WRITTEN;
use atomos_journal::{Journal, Priority};

/// The schema's identifier: the application's.
pub const SCHEMA: &str = "de.ts13.atomos.Camera";

/// The keys of the schema.
pub mod keys {
    /// Whether pictures or videos are taken, or codes read: `picture`,
    /// `video` or `qr-detection`.
    pub const CAPTURE_MODE: &str = "capture-mode";
    /// The `PipeWire` node name of the camera last chosen; empty for none.
    pub const LAST_CAMERA: &str = "last-camera-id";
    /// The countdown before the shutter's command: `off`, `three-seconds`
    /// or `ten-seconds`.
    pub const COUNTDOWN: &str = "countdown";
    /// Whether a picture taken sounds the shutter.
    pub const SHUTTER_SOUND: &str = "play-shutter-sound";
    /// Whether the viewfinder shows the rule of thirds.
    pub const GUIDELINES: &str = "show-composition-guidelines";
    /// Whether the viewfinder mirrors a camera facing the person.
    pub const MIRROR: &str = "mirror-viewfinder";
    /// Whether a video records sound.
    pub const RECORD_SOUND: &str = "enable-audio-recording";
    /// The sound server's name of the microphone a video records, empty
    /// for the session's default, and its description.
    pub const MICROPHONE: &str = "microphone";
    /// How a picture is encoded: `jpeg` or `png`.
    pub const PICTURE_FORMAT: &str = "picture-format";
}

/// Says in the journal a setting the settings refused to write: the
/// choice is kept until the window closes, and not after.
pub fn written(result: Result<(), glib::BoolError>) {
    unwritten(&mut atomos_journal::Process, result.err().as_ref());
}

/// Says in `journal` the settings' refusal `refused`, where they refused,
/// as [`APP_SETTING_NOT_WRITTEN`].
fn unwritten(journal: &mut dyn Journal, refused: Option<&glib::BoolError>) {
    if let Some(error) = refused {
        journal.say(
            Priority::Warning,
            &APP_SETTING_NOT_WRITTEN,
            format_args!(
                "a setting could not be written: {}",
                atomos_error::said(error)
            ),
        );
    }
}

/// The sound server's name of the microphone the settings choose, empty
/// for the session's default, and its description, which a toast and the
/// preferences show while it is not connected.
#[must_use]
pub fn microphone(settings: &gio::Settings) -> (String, String) {
    gio::prelude::SettingsExtManual::get(settings, keys::MICROPHONE)
}

#[cfg(test)]
mod tests {
    use atomos_journal::message::desktop::APP_SETTING_NOT_WRITTEN;
    use atomos_journal::{Priority, Recording};

    use super::{unwritten, written};

    /// Requirement: a setting the settings refuse is said as
    /// `app-setting-not-written`, at warning, with the refusal; one written
    /// says nothing. Technique: equivalence -- written and refused.
    #[test]
    fn a_setting_not_written_is_said_and_one_written_is_not() {
        let refused = glib::BoolError::new(
            "the key is not writable",
            file!(),
            "a_setting_not_written_is_said_and_one_written_is_not",
            line!(),
        );
        let mut journal = Recording::default();
        unwritten(&mut journal, None);
        assert_eq!(journal.said(), Vec::<&str>::new());
        unwritten(&mut journal, Some(&refused));
        let said = journal.of(&APP_SETTING_NOT_WRITTEN);
        assert_eq!(said.len(), 1, "{journal:?}");
        assert_eq!(said[0].priority, Priority::Warning);
        assert!(
            said[0].text.ends_with(": the key is not writable"),
            "{said:?}"
        );
        // Said through the function held above, on the test's standard
        // error, which the runner keeps.
        written(Ok(()));
        written(Err(refused));
    }
}
