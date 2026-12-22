// SPDX-License-Identifier: GPL-3.0-or-later

//! The Camera's settings: the schema's identifier and keys
//! (`data/de.ts13.atomos.Camera.gschema.xml`, ported from GNOME Camera's
//! `data/org.gnome.Snapshot.gschema.xml.in`).
//!
//! The capture mode is bound to the window's mode toggles; the last camera
//! is written as a camera is chosen, so that the next start opens it again.
//! The rest are the person's, changed in the preferences, the countdown's
//! menu and the primary menu, and read where they are used. The window's
//! size and whether it is maximised are the kit's keys
//! (`atomos_desktop_kit::window_state`).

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
    /// How a video is encoded: `vp9-webm` or `av1-webm`.
    pub const VIDEO_FORMAT: &str = "video-format";
    /// Each camera's mode the person chose, by its `PipeWire` node name:
    /// width, height and the rate's numerator and denominator. A camera
    /// not named is read in the automatic mode.
    pub const CAMERA_MODES: &str = "camera-modes";
}

/// Says in the journal a setting the settings refused to write: the
/// choice is kept until the window closes, and not after.
pub fn written(result: Result<(), glib::BoolError>) {
    if let Some(said) = unwritten(result.err().as_ref()) {
        atomos_desktop_kit::journal::say(atomos_journal::Priority::Warning, &said);
    }
}

/// What [`written`] says of `refused`, the settings' refusal, where they
/// refused.
fn unwritten(refused: Option<&glib::BoolError>) -> Option<String> {
    refused
        .map(|error| atomos_desktop_kit::journal::failure("a setting could not be written", error))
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
    use super::{unwritten, written};

    #[test]
    fn a_setting_not_written_is_said_and_one_written_is_not() {
        let refused = glib::BoolError::new(
            "the key is not writable",
            file!(),
            "a_setting_not_written_is_said_and_one_written_is_not",
            line!(),
        );
        assert_eq!(unwritten(None), None);
        assert_eq!(
            unwritten(Some(&refused)).as_deref(),
            Some("a setting could not be written: the key is not writable")
        );
        // Said through the function held above, on the test's standard
        // error, which the runner keeps.
        written(Ok(()));
        written(Err(refused));
    }
}
