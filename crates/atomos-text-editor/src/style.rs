// SPDX-License-Identifier: GPL-3.0-or-later

//! The program's look: the style scheme a page is drawn in, the scheme it
//! prints in, and the system's monospace font (GNOME Text Editor 51.0's
//! `editor-application.c`, `editor-page-settings.c`'s font).
//!
//! No app of the atomos Desktop sets its own colour scheme (the owner,
//! 2026-12-20; the rulebook, R23.2 and R23.10): the desktop's light, dark
//! and high-contrast styles, which libadwaita follows, choose the scheme a
//! page is drawn in -- GtkSourceView's `Adwaita` and `Adwaita-dark`, and
//! `classic` and `classic-dark` in high contrast. Upstream's style
//! variant, its scheme chooser and its recolouring of the window after the
//! scheme are dropped with that choice.
//!
//! The system's monospace font is libadwaita's to read
//! (`AdwStyleManager:monospace-font-name`, libadwaita 1.7), which follows
//! the desktop's setting through the Settings portal itself; the program
//! asks nothing on the bus (upstream asked the portal synchronously at
//! start-up, #92).

use std::path::Path;

/// Where the style scheme the program prints with is installed.
pub const SCHEMES_DIRECTORY: &str = "/usr/share/atomos-text-editor/styles";

/// The scheme of the light style.
pub const LIGHT_SCHEME: &str = "Adwaita";

/// The scheme of the dark style.
pub const DARK_SCHEME: &str = "Adwaita-dark";

/// The scheme of the light high-contrast style: GtkSourceView's black on
/// white with no tinted background, the strongest contrast it ships.
pub const HIGH_CONTRAST_SCHEME: &str = "classic";

/// The scheme of the dark high-contrast style: the same, white on black.
pub const DARK_HIGH_CONTRAST_SCHEME: &str = "classic-dark";

/// Puts the schemes in `directory` ahead of the system's: the printing
/// scheme the program brings.
pub fn add_schemes(directory: &Path) {
    if let Some(directory) = directory.to_str() {
        sourceview5::StyleSchemeManager::default().prepend_search_path(directory);
    }
}

/// The font used where the desktop names none.
pub const FALLBACK_FONT: &str = "Monospace 11";

/// The scheme of the style libadwaita now draws in, by [`scheme_name`].
#[must_use]
pub fn scheme() -> Option<sourceview5::StyleScheme> {
    let styles = adw::StyleManager::default();
    sourceview5::StyleSchemeManager::default()
        .scheme(scheme_name(styles.is_high_contrast(), styles.is_dark()))
}

/// The name of the scheme of a style, high contrast or not, dark or light.
#[must_use]
pub const fn scheme_name(high_contrast: bool, dark: bool) -> &'static str {
    match (high_contrast, dark) {
        (true, true) => DARK_HIGH_CONTRAST_SCHEME,
        (true, false) => HIGH_CONTRAST_SCHEME,
        (false, true) => DARK_SCHEME,
        (false, false) => LIGHT_SCHEME,
    }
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
/// draws in -- dark or light, high contrast or not -- changes.
pub fn connect_changed<F: Fn() + Clone + 'static>(f: F) -> [glib::SignalHandlerId; 3] {
    let manager = adw::StyleManager::default();
    let font = f.clone();
    let contrast = f.clone();
    [
        manager.connect_monospace_font_name_notify(move |_| font()),
        manager.connect_dark_notify(move |_| f()),
        manager.connect_high_contrast_notify(move |_| contrast()),
    ]
}

#[cfg(test)]
mod tests {
    use super::{
        DARK_HIGH_CONTRAST_SCHEME, DARK_SCHEME, HIGH_CONTRAST_SCHEME, LIGHT_SCHEME, scheme_name,
    };

    /// Each of the four styles draws in its own scheme.
    #[test]
    fn each_style_draws_in_its_scheme() {
        assert_eq!(scheme_name(true, false), HIGH_CONTRAST_SCHEME);
        assert_eq!(scheme_name(true, true), DARK_HIGH_CONTRAST_SCHEME);
        assert_eq!(scheme_name(false, true), DARK_SCHEME);
        assert_eq!(scheme_name(false, false), LIGHT_SCHEME);
    }
}
