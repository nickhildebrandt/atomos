// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-application.c`, `src/editor-page-settings.c`;
//! ported to Rust, the scheme the desktop's style chooses and the monospace font
//! libadwaita's.
//!
//! The program's look: the style scheme a page is drawn in, the scheme it
//! prints in, and the system's monospace font (GNOME Text Editor's
//! `editor-application.c`, `editor-page-settings.c`'s font).
//!
//! No app of the atomos Desktop sets its own colour scheme (the owner,
//! 2026-12-20; the rulebook, R23.2 and R23.10): the desktop's light and
//! dark styles, which libadwaita follows, choose the scheme a page is drawn
//! in -- GtkSourceView's `Adwaita` and `Adwaita-dark`. Upstream's style
//! variant, its scheme chooser and its recolouring of the window after the
//! scheme are dropped with that choice.
//!
//! The system's monospace font is libadwaita's to read
//! (`AdwStyleManager:monospace-font-name`, libadwaita 1.7), which follows
//! the desktop's setting through the Settings portal itself; the program
//! asks nothing on the bus (upstream asked the portal synchronously at
//! start-up, #92).
//!
//! The scheme the program prints in, upstream's `printing`, is in the
//! program's resource (`resources`), which GtkSourceView searches first.

/// The scheme of the light style.
pub const LIGHT_SCHEME: &str = "Adwaita";

/// The scheme of the dark style.
pub const DARK_SCHEME: &str = "Adwaita-dark";

/// The font used where the desktop names none.
pub const FALLBACK_FONT: &str = "Monospace 11";

/// The scheme of the style libadwaita now draws in, by [`scheme_name`].
#[must_use]
pub fn scheme() -> Option<sourceview5::StyleScheme> {
    sourceview5::StyleSchemeManager::default()
        .scheme(scheme_name(adw::StyleManager::default().is_dark()))
}

/// The name of the scheme of a style, dark or light.
#[must_use]
pub const fn scheme_name(dark: bool) -> &'static str {
    if dark { DARK_SCHEME } else { LIGHT_SCHEME }
}

/// The desktop's monospace font, else the fallback.
#[must_use]
pub fn system_font() -> String {
    let font = adw::StyleManager::default().monospace_font_name();
    if font.is_empty() {
        FALLBACK_FONT.to_owned()
    } else {
        font.to_string()
    }
}

/// Calls `f` whenever the desktop's monospace font, or the style it
/// draws in -- dark or light -- changes.
pub fn connect_changed<F: Fn() + Clone + 'static>(f: F) -> [glib::SignalHandlerId; 2] {
    let manager = adw::StyleManager::default();
    let font = f.clone();
    [
        manager.connect_monospace_font_name_notify(move |_| font()),
        manager.connect_dark_notify(move |_| f()),
    ]
}

#[cfg(test)]
mod tests {
    use super::{DARK_SCHEME, LIGHT_SCHEME, scheme_name};

    /// Each of the two styles draws in its own scheme.
    #[test]
    fn each_style_draws_in_its_scheme() {
        assert_eq!(scheme_name(true), DARK_SCHEME);
        assert_eq!(scheme_name(false), LIGHT_SCHEME);
    }
}
