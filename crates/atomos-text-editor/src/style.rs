// SPDX-License-Identifier: GPL-3.0-or-later

//! The program's look: the style schemes it brings, the light or dark
//! variant a person chose, the scheme a page is drawn in, and the system's
//! monospace font (GNOME Text Editor 51.0's `editor-application.c`,
//! `editor-recoloring.c`'s variant lookup, `editor-page-settings.c`'s font).
//!
//! The system's monospace font is libadwaita's to read
//! (`AdwStyleManager:monospace-font-name`, libadwaita 1.7), which follows
//! the desktop's setting through the Settings portal itself; the program
//! asks nothing on the bus (upstream asked the portal synchronously at
//! start-up, #92).

use std::path::Path;

use atomos_text_editor_model::recolouring;
use gtk::prelude::*;

use crate::settings::{self, StyleVariant, keys};

/// Where the style schemes the program brings are installed: upstream's
/// `builder` and `peninsula`, and the scheme used for printing.
pub const SCHEMES_DIRECTORY: &str = "/usr/share/atomos-text-editor/styles";

/// The scheme used where the chosen one is not installed.
pub const FALLBACK_SCHEME: &str = "Adwaita";

/// The font used where the desktop names none.
pub const FALLBACK_FONT: &str = "Monospace 11";

/// Puts the schemes in `directory` ahead of the system's, so that a scheme
/// of the program's own wins over one of the same name.
pub fn add_schemes(directory: &Path) {
    if let Some(directory) = directory.to_str() {
        sourceview5::StyleSchemeManager::default().prepend_search_path(directory);
    }
}

/// Makes libadwaita follow the variant chosen in `settings`, now and as it
/// changes.
pub fn follow_variant(settings: &gio::Settings) {
    let apply = |settings: &gio::Settings| {
        let variant = settings::enumerated::<StyleVariant>(settings, keys::STYLE_VARIANT)
            .unwrap_or(StyleVariant::Follow);
        adw::StyleManager::default().set_color_scheme(variant.colour_scheme());
    };
    apply(settings);
    settings.connect_changed(Some(keys::STYLE_VARIANT), move |settings, _| {
        apply(settings);
    });
}

/// The rules of the high contrast style.
const HIGH_CONTRAST: &str = include_str!("../data/style-hc.css");

/// Puts the high contrast style's rules on `display` while that style is
/// on, now and as it changes, as libadwaita loads an application's
/// `style-hc.css`; above the program's stylesheet, whose rules they
/// replace.
pub fn follow_contrast(display: &gtk::gdk::Display) {
    let display = display.clone();
    let provider = gtk::CssProvider::new();
    provider.load_from_string(HIGH_CONTRAST);
    let apply = move |styles: &adw::StyleManager| {
        if styles.is_high_contrast() {
            gtk::style_context_add_provider_for_display(
                &display,
                &provider,
                gtk::STYLE_PROVIDER_PRIORITY_APPLICATION + 1,
            );
        } else {
            gtk::style_context_remove_provider_for_display(&display, &provider);
        }
    };
    let styles = adw::StyleManager::default();
    apply(&styles);
    styles.connect_high_contrast_notify(apply);
}

/// The scheme `identifier` in its dark or light variant, as libadwaita now
/// draws, else the fallback scheme.
#[must_use]
pub fn scheme(identifier: &str, dark: bool) -> Option<sourceview5::StyleScheme> {
    let manager = sourceview5::StyleSchemeManager::default();
    let chosen = manager
        .scheme(identifier)
        .or_else(|| manager.scheme(FALLBACK_SCHEME))?;
    let key = if dark {
        "dark-variant"
    } else {
        "light-variant"
    };
    let mapped = chosen.metadata(key);
    recolouring::variant_candidates(&chosen.id(), mapped.as_deref(), dark)
        .iter()
        .find_map(|candidate| manager.scheme(candidate))
        .or(Some(chosen))
}

/// Whether libadwaita now draws dark.
#[must_use]
pub fn dark() -> bool {
    adw::StyleManager::default().is_dark()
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

/// Calls `f` whenever the desktop's monospace font or the drawn variant
/// changes.
pub fn connect_changed<F: Fn() + Clone + 'static>(f: F) -> [glib::SignalHandlerId; 2] {
    let manager = adw::StyleManager::default();
    let font = f.clone();
    [
        manager.connect_monospace_font_name_notify(move |_| font()),
        manager.connect_dark_notify(move |_| f()),
    ]
}

/// GtkSourceView's scheme read as the recolouring asks it.
#[derive(Debug)]
pub struct Scheme {
    /// The scheme.
    scheme: sourceview5::StyleScheme,
    /// Its identifier, held for the borrow the recolouring takes.
    identifier: String,
}

impl Scheme {
    /// `scheme` as the recolouring reads it.
    #[must_use]
    pub fn new(scheme: &sourceview5::StyleScheme) -> Self {
        Self {
            scheme: scheme.clone(),
            identifier: scheme.id().to_string(),
        }
    }
}

/// A colour as CSS names it, read as the recolouring's.
fn rgba(text: &str) -> Option<recolouring::Rgba> {
    let colour = gtk::gdk::RGBA::parse(text).ok()?;
    Some(recolouring::Rgba {
        red: colour.red(),
        green: colour.green(),
        blue: colour.blue(),
        alpha: colour.alpha(),
    })
}

impl recolouring::Scheme for Scheme {
    fn identifier(&self) -> &str {
        &self.identifier
    }

    fn metadata(&self, key: &str) -> Option<String> {
        self.scheme.metadata(key).map(|value| value.to_string())
    }

    fn metadata_colour(&self, key: &str) -> Option<recolouring::Rgba> {
        self.scheme.metadata(key).and_then(|value| rgba(&value))
    }

    fn foreground(&self, style: &str) -> Option<recolouring::Rgba> {
        let style = self.scheme.style(style)?;
        if !style.property::<bool>("foreground-set") {
            return None;
        }
        style
            .property::<Option<String>>("foreground")
            .and_then(|value| rgba(&value))
    }

    fn background(&self, style: &str) -> Option<recolouring::Rgba> {
        let style = self.scheme.style(style)?;
        if !style.property::<bool>("background-set") {
            return None;
        }
        style
            .property::<Option<String>>("background")
            .and_then(|value| rgba(&value))
    }
}
