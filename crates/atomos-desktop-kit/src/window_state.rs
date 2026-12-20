// SPDX-License-Identifier: Apache-2.0

//! A window's size and whether it is maximised, remembered across sessions
//! in the app's own settings (the desktop's rulebook, R23.13), as GNOME's
//! apps remember them: `window-width`, `window-height` and
//! `window-maximized`. They are written when the window closes, not while
//! it is resized -- a window being dragged larger is not a person's setting
//! (R8.3's one exception) -- and a size never written leaves the template's
//! own.

use adw::prelude::*;

/// The key of the width the window had, not maximised.
pub const WIDTH: &str = "window-width";

/// The key of the height the window had, not maximised.
pub const HEIGHT: &str = "window-height";

/// The key of whether it was maximised.
pub const MAXIMIZED: &str = "window-maximized";

/// Why a window's state cannot be remembered.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the settings schema {schema} has no key {key}, which a window's state is kept in")]
pub struct Error {
    /// The schema.
    pub schema: String,
    /// The key it lacks.
    pub key: &'static str,
}

/// Gives `window` the size and maximised state `settings` keep, and writes
/// them back when it closes.
///
/// # Errors
///
/// [`Error`] where the schema lacks one of the keys, which GLib would abort
/// the process on: nothing is read or written then.
pub fn remember(window: &impl IsA<gtk::Window>, settings: &gio::Settings) -> Result<(), Error> {
    let schema = settings.settings_schema();
    for key in [WIDTH, HEIGHT, MAXIMIZED] {
        if !schema.as_ref().is_some_and(|schema| schema.has_key(key)) {
            return Err(Error {
                schema: settings.schema_id().map_or_else(String::new, String::from),
                key,
            });
        }
    }
    let window = window.as_ref();
    let (width, height) = (settings.int(WIDTH), settings.int(HEIGHT));
    if width > 0 && height > 0 {
        window.set_default_size(width, height);
    }
    if settings.boolean(MAXIMIZED) {
        window.maximize();
    }
    window.connect_close_request(glib::clone!(
        #[strong]
        settings,
        move |window| {
            written(window, &settings);
            glib::Propagation::Proceed
        }
    ));
    Ok(())
}

/// Writes `window`'s size, as it would be unmaximised, and whether it is
/// maximised. A key the backend refuses to write is left as it was.
pub fn written(window: &gtk::Window, settings: &gio::Settings) {
    let (width, height) = window.default_size();
    let _ = settings.set_int(WIDTH, width);
    let _ = settings.set_int(HEIGHT, height);
    let _ = settings.set_boolean(MAXIMIZED, window.is_maximized());
}
