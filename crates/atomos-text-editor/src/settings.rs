// SPDX-License-Identifier: GPL-3.0-or-later

//! The Text Editor's settings: the schema's identifier and keys, and the
//! enumerations and flags it declares, mirrored as GLib types so that a key
//! binds to a property by its nick (`data/de.ts13.atomos.TextEditor.gschema.xml`,
//! ported from GNOME Text Editor 51.0's `data/org.gnome.TextEditor.gschema.xml`).
//!
//! Upstream's string keys with a list of choices (`style-variant`,
//! `indent-style`, `keybindings`) are enumerations here (the rulebook,
//! R8.1), with upstream's words as their nicks.

/// The schema's identifier: the application's.
pub const SCHEMA: &str = "de.ts13.atomos.TextEditor";

/// The keys of the schema.
pub mod keys {
    /// The seconds before a draft is written, `u`.
    pub const AUTO_SAVE_DELAY: &str = "auto-save-delay";
    /// Light, dark or the system's style, an enumeration.
    pub const STYLE_VARIANT: &str = "style-variant";
    /// Tabs or spaces, an enumeration.
    pub const INDENT_STYLE: &str = "indent-style";
    /// Whether a new line takes the indentation of the line before, `b`.
    pub const AUTO_INDENT: &str = "auto-indent";
    /// The columns of a tab, `u`.
    pub const TAB_WIDTH: &str = "tab-width";
    /// The columns of an indentation, or -1 for the tab's, `i`.
    pub const INDENT_WIDTH: &str = "indent-width";
    /// Whether lines are numbered, `b`.
    pub const SHOW_LINE_NUMBERS: &str = "show-line-numbers";
    /// Whether the right margin is drawn, `b`.
    pub const SHOW_RIGHT_MARGIN: &str = "show-right-margin";
    /// The column of the right margin, `u`.
    pub const RIGHT_MARGIN_POSITION: &str = "right-margin-position";
    /// Whether the overview map is shown, `b`.
    pub const SHOW_MAP: &str = "show-map";
    /// Whether the background grid is drawn, `b`.
    pub const SHOW_GRID: &str = "show-grid";
    /// Whether the cursor's line is highlighted, `b`.
    pub const HIGHLIGHT_CURRENT_LINE: &str = "highlight-current-line";
    /// Whether lines wrap, `b`.
    pub const WRAP_TEXT: &str = "wrap-text";
    /// Whether the system's monospace font is used, `b`.
    pub const USE_SYSTEM_FONT: &str = "use-system-font";
    /// The font used otherwise, `s`.
    pub const CUSTOM_FONT: &str = "custom-font";
    /// The style scheme's identifier, `s`.
    pub const STYLE_SCHEME: &str = "style-scheme";
    /// Whether a document's own settings are discovered, `b`.
    pub const DISCOVER_SETTINGS: &str = "discover-settings";
    /// Whether the session is restored, `b`.
    pub const RESTORE_SESSION: &str = "restore-session";
    /// Whether the window takes the style scheme's colours, `b`.
    pub const RECOLOUR_WINDOW: &str = "recolor-window";
    /// The keys of the editing view, an enumeration.
    pub const KEYBINDINGS: &str = "keybindings";
    /// The folder last saved into, a URI, `s`.
    pub const LAST_SAVE_DIRECTORY: &str = "last-save-directory";
    /// Which white space is drawn, flags.
    pub const DRAW_SPACES: &str = "draw-spaces";
    /// Whether GtkSourceView's snippets are offered, `b`.
    pub const ENABLE_SNIPPETS: &str = "enable-snippets";
    /// The height of a line, a multiple of the font's, `d`.
    pub const LINE_HEIGHT: &str = "line-height";
    /// Whether matching brackets are highlighted, `b`.
    pub const HIGHLIGHT_MATCHING_BRACKETS: &str = "highlight-matching-brackets";
}

/// Light, dark, or the system's style (`style-variant`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, glib::Enum)]
#[enum_type(name = "AtomosTextEditorStyleVariant")]
pub enum StyleVariant {
    /// The system's.
    #[default]
    #[enum_value(nick = "follow")]
    Follow,
    /// Always light.
    #[enum_value(nick = "light")]
    Light,
    /// Always dark.
    #[enum_value(nick = "dark")]
    Dark,
}

impl StyleVariant {
    /// The colour scheme libadwaita draws in for the variant.
    #[must_use]
    pub const fn colour_scheme(self) -> adw::ColorScheme {
        match self {
            Self::Follow => adw::ColorScheme::Default,
            Self::Light => adw::ColorScheme::ForceLight,
            Self::Dark => adw::ColorScheme::ForceDark,
        }
    }
}

/// Tabs or spaces (`indent-style`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, glib::Enum)]
#[enum_type(name = "AtomosTextEditorIndentStyle")]
pub enum IndentStyle {
    /// Tab characters.
    #[default]
    #[enum_value(nick = "tab")]
    Tab,
    /// Spaces.
    #[enum_value(nick = "space")]
    Space,
}

/// The keys of the editing view (`keybindings`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, glib::Enum)]
#[enum_type(name = "AtomosTextEditorKeybindings")]
pub enum Keybindings {
    /// GTK's and GtkSourceView's own.
    #[default]
    #[enum_value(nick = "default")]
    Default,
    /// Vim's, through GtkSourceView's Vim input method.
    #[enum_value(nick = "vim")]
    Vim,
}

/// The flags type of `draw-spaces`, in a module of its own: `glib::flags`
/// drops the documentation of the type and its values it generates.
mod draw_spaces {
    #![expect(
        missing_docs,
        reason = "glib::flags drops the documentation of what it generates"
    )]

    /// Which white space the view draws (`draw-spaces`), the schema's flags.
    #[glib::flags(name = "AtomosTextEditorDrawSpaces")]
    pub enum DrawSpaces {
        /// Spaces.
        #[flags_value(nick = "space")]
        SPACE = 1,
        /// Tabs.
        #[flags_value(nick = "tab")]
        TAB = 2,
        /// Line ends.
        #[flags_value(nick = "newline")]
        NEWLINE = 4,
        /// No-break spaces.
        #[flags_value(nick = "nbsp")]
        NBSP = 8,
        /// White space at a line's start.
        #[flags_value(nick = "leading")]
        LEADING = 16,
        /// White space inside a line's text.
        #[flags_value(nick = "text")]
        TEXT = 32,
        /// White space at a line's end.
        #[flags_value(nick = "trailing")]
        TRAILING = 64,
    }
}

pub use draw_spaces::DrawSpaces;

/// The value of an enumeration key, read by its nick, which the program's
/// mirrored enumerations share with the schema; `None` where the nick is not
/// one of the enumeration's.
#[must_use]
pub fn enumerated<T>(settings: &gio::Settings, key: &str) -> Option<T>
where
    T: glib::prelude::StaticType + for<'a> glib::value::FromValue<'a> + 'static,
{
    by_nick(&gio::prelude::SettingsExt::string(settings, key))
}

/// The value of a mirrored enumeration whose nick is `nick`; `None` where
/// it is not one of the enumeration's.
#[must_use]
pub fn by_nick<T>(nick: &str) -> Option<T>
where
    T: glib::prelude::StaticType + for<'a> glib::value::FromValue<'a> + 'static,
{
    let class = glib::EnumClass::with_type(T::static_type())?;
    class.value_by_nick(nick)?.to_value(&class).get::<T>().ok()
}

#[cfg(test)]
mod tests {
    use super::StyleVariant;

    /// Each style variant draws in its colour scheme.
    #[test]
    fn each_variant_draws_in_its_colour_scheme() {
        assert_eq!(
            StyleVariant::Follow.colour_scheme(),
            adw::ColorScheme::Default
        );
        assert_eq!(
            StyleVariant::Light.colour_scheme(),
            adw::ColorScheme::ForceLight
        );
        assert_eq!(
            StyleVariant::Dark.colour_scheme(),
            adw::ColorScheme::ForceDark
        );
    }
}
