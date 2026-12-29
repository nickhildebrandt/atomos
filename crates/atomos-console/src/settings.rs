// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `console`: `data/org.gnome.Console.gschema.xml.in`; ported to Rust, the keys renamed
//! into atomos's namespace, the window's size the compositor's.
//!
//! The Console's settings: the schema's identifier and keys
//! (`data/de.ts13.atomos.Console.gschema.xml`, ported from GNOME Console's
//! `data/org.gnome.Console.gschema.xml.in`), and the font they choose.
//!
//! Every window and tab reads the same keys, as upstream's: the text's
//! size is the application's, so that a zoom in one window is the zoom in
//! every window, and is remembered. The window's size and whether it is
//! maximised are the compositor's to keep, not the app's (decision 0361).

use gio::prelude::*;

/// The schema's identifier: the application's.
pub const SCHEMA: atomos_namespace::ReverseDomainName = atomos_namespace::name!("Console");

/// The keys of the schema.
pub mod keys {
    /// The text's size, a factor of the font's, `d`.
    pub const FONT_SCALE: &str = "font-scale";
    /// The font chosen, a Pango description, `s`.
    pub const CUSTOM_FONT: &str = "custom-font";
    /// Whether the desktop's monospace font is used, `b`.
    pub const USE_SYSTEM_FONT: &str = "use-system-font";
    /// Whether every line is kept, `b`.
    pub const IGNORE_SCROLLBACK_LIMIT: &str = "ignore-scrollback-limit";
    /// How many lines are kept, `x`.
    pub const SCROLLBACK_LINES: &str = "scrollback-lines";
    /// Whether the bell sounds, `b`.
    pub const AUDIBLE_BELL: &str = "audible-bell";
    /// Whether the bell flashes the header, `b`.
    pub const VISUAL_BELL: &str = "visual-bell";
    /// Whether Ctrl+S and Ctrl+Q stop and resume the output, `b`.
    pub const SOFTWARE_FLOW_CONTROL: &str = "software-flow-control";
}

/// The desktop's monospace font where libadwaita knows none, as the text
/// editor's.
pub const FALLBACK_FONT: &str = "Monospace 11";

/// The font the terminals draw in, as Pango describes it: the person's
/// where the settings choose one and it names a family or a size, else
/// the desktop's monospace font (upstream's `resolve_font`).
#[must_use]
pub fn font(settings: &gio::Settings) -> gtk::pango::FontDescription {
    let custom = settings.string(keys::CUSTOM_FONT);
    if !settings.boolean(keys::USE_SYSTEM_FONT) && !custom.is_empty() {
        let description = gtk::pango::FontDescription::from_string(&custom);
        if description.family().is_some() || description.size() > 0 {
            return description;
        }
    }
    gtk::pango::FontDescription::from_string(&system_font())
}

/// The desktop's monospace font.
#[must_use]
pub fn system_font() -> String {
    or_fallback(&adw::StyleManager::default().monospace_font_name())
}

/// `font`, the desktop's monospace font as libadwaita says it, or
/// [`FALLBACK_FONT`] where it says none.
#[must_use]
pub fn or_fallback(font: &str) -> String {
    if font.is_empty() {
        FALLBACK_FONT.to_owned()
    } else {
        font.to_owned()
    }
}

/// How many lines a terminal keeps above its screen: `-1`, VTE's
/// "every line", where the limit is ignored.
#[must_use]
pub fn scrollback(settings: &gio::Settings) -> i64 {
    if settings.boolean(keys::IGNORE_SCROLLBACK_LIMIT) {
        -1
    } else {
        settings.int64(keys::SCROLLBACK_LINES)
    }
}
