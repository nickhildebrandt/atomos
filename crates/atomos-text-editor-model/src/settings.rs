// SPDX-License-Identifier: GPL-3.0-or-later

//! The settings of one page, and how they are resolved from the layers
//! that answer them: src/editor-page-settings.c,
//! src/editor-page-settings-provider.h and src/editor-page-gsettings.c of
//! GNOME Text Editor 51.0.
//!
//! Upstream asks its providers, in order, for each setting, and takes the
//! answer of the first that gives one:
//!
//! 1. what the person chose for the page in its properties panel ([`Layers::page`]);
//! 2. the document's modelines ([`crate::modeline`]);
//! 3. the `.editorconfig` files above the document ([`crate::editorconfig`]);
//! 4. the defaults of the document's language ([`crate::defaults`]);
//! 5. the person's preferences, GSettings' `org.gnome.TextEditor`, which
//!    answer every setting.
//!
//! The second to the fourth take part only while the preference
//! `discover-settings` is on. Each of the first four is a [`Layer`], whose
//! every field may be left unanswered; the preferences are a [`Settings`],
//! whose every field holds a value. [`resolve`] answers the page's
//! [`Settings`] and, for each, the [`Source`] that answered it, which the
//! properties panel may show.
//!
//! The settings keep upstream's names, which are the keys of GSettings'
//! schema and the properties of `EditorPageSettings` with `-` written `_`;
//! their values are typed: a width of 1 to 32 columns is a [`Width`],
//! upstream's indent width of -1, "as wide as a tab", is
//! [`IndentWidth::TabWidth`], a right margin of 1 to 1000 columns is a
//! [`MarginPosition`], and the custom font, which upstream leaves `NULL`
//! for the system's monospace font, is a [`Font`]. A value beyond its range
//! cannot be held, so no layer can hand GtkSourceView a width its property
//! refuses (upstream handed it what a modeline or an `.editorconfig` said,
//! and GLib refused it with a warning).
//!
//! Upstream's `EditorPageSettings` kept a setting no provider answered at
//! the value it last had; only `implicit-trailing-newline` is answered by no
//! preference, and the preferences here answer it too: with `true`, the
//! value upstream starts every page with. A page whose language defaults
//! or `.editorconfig` set it, and on which `discover-settings` is then
//! turned off, takes `true` again rather than keeping the discovered value.

use std::fmt;
use std::str::FromStr;

/// A number of columns from 1 to 32: the range of GtkSourceView's
/// `tab-width` and of GSettings' `tab-width` key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Width(u8);

impl Width {
    /// The narrowest width.
    pub const MINIMUM: u32 = 1;
    /// The widest width.
    pub const MAXIMUM: u32 = 32;

    /// The width of `columns` columns, or `None` beyond 1 to 32.
    #[must_use]
    pub fn new(columns: u32) -> Option<Self> {
        if (Self::MINIMUM..=Self::MAXIMUM).contains(&columns) {
            u8::try_from(columns).ok().map(Self)
        } else {
            None
        }
    }

    /// The number of columns.
    #[must_use]
    pub fn get(self) -> u32 {
        u32::from(self.0)
    }
}

/// How wide one level of indentation is: upstream's `indent-width`, whose
/// -1 says "as wide as a tab".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IndentWidth {
    /// As wide as the tab width: upstream's -1.
    TabWidth,
    /// A number of columns of its own.
    Columns(Width),
}

impl IndentWidth {
    /// The indent width of GSettings' and GtkSourceView's `indent-width`
    /// value: -1 is the tab width, 1 to 32 are columns, and anything else,
    /// 0 among them, is `None`.
    #[must_use]
    pub fn new(value: i32) -> Option<Self> {
        if value == -1 {
            Some(Self::TabWidth)
        } else {
            u32::try_from(value)
                .ok()
                .and_then(Width::new)
                .map(Self::Columns)
        }
    }

    /// The value GSettings and GtkSourceView take: -1 for the tab width.
    #[must_use]
    pub fn get(self) -> i32 {
        match self {
            Self::TabWidth => -1,
            Self::Columns(width) => i32::from(width.0),
        }
    }
}

/// The column of the right margin, from 1 to 1000: the range of
/// GSettings' `right-margin-position` and of GtkSourceView's property.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MarginPosition(u16);

impl MarginPosition {
    /// The first column the margin may stand at.
    pub const MINIMUM: u32 = 1;
    /// The last column the margin may stand at.
    pub const MAXIMUM: u32 = 1000;

    /// The margin at `column`, or `None` beyond 1 to 1000.
    #[must_use]
    pub fn new(column: u32) -> Option<Self> {
        if (Self::MINIMUM..=Self::MAXIMUM).contains(&column) {
            u16::try_from(column).ok().map(Self)
        } else {
            None
        }
    }

    /// The column.
    #[must_use]
    pub fn get(self) -> u32 {
        u32::from(self.0)
    }
}

/// The font a page is shown in: upstream's `custom-font`, which is `NULL`
/// when the system's monospace font is used.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Font {
    /// The system's monospace font.
    System,
    /// A font of the person's choice, as Pango describes it
    /// (`Monospace 11`).
    Custom(String),
}

impl Font {
    /// The font the preferences answer, as upstream's GSettings provider
    /// does: the system's while `use-system-font` is on, else
    /// `custom-font`.
    #[must_use]
    pub fn of_preferences(use_system_font: bool, custom_font: &str) -> Self {
        if use_system_font {
            Self::System
        } else {
            Self::Custom(custom_font.to_owned())
        }
    }
}

/// Whether the light or dark variant of a style is shown: GSettings'
/// `style-variant`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StyleVariant {
    /// The variant the desktop prefers.
    Follow,
    /// The light variant.
    Light,
    /// The dark variant.
    Dark,
}

impl StyleVariant {
    /// The word GSettings writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Follow => "follow",
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }
}

impl FromStr for StyleVariant {
    type Err = Error;

    fn from_str(word: &str) -> Result<Self, Error> {
        [Self::Follow, Self::Light, Self::Dark]
            .into_iter()
            .find(|variant| variant.word() == word)
            .ok_or_else(|| Error::StyleVariant {
                word: word.to_owned(),
            })
    }
}

impl fmt::Display for StyleVariant {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// What a value of the preferences did not say.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A style variant that is none of `follow`, `light` and `dark`.
    #[error("{word:?} is no style variant: follow, light or dark")]
    StyleVariant {
        /// What was written.
        word: String,
    },
}

/// The settings one layer answers, each left `None` where it does not: a
/// provider of upstream's `EditorPageSettingsProvider`, whose getters
/// answer `FALSE` for a setting they leave to the next.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Layer {
    /// The font the page is shown in.
    pub custom_font: Option<Font>,
    /// The identifier of GtkSourceView's style scheme.
    pub style_scheme: Option<String>,
    /// The light or the dark variant of the style.
    pub style_variant: Option<StyleVariant>,
    /// Whether the Tab key and indentation insert spaces.
    pub insert_spaces_instead_of_tabs: Option<bool>,
    /// The column of the right margin.
    pub right_margin_position: Option<MarginPosition>,
    /// Whether line numbers are shown.
    pub show_line_numbers: Option<bool>,
    /// Whether the right margin is shown.
    pub show_right_margin: Option<bool>,
    /// Whether the system's monospace font is used.
    pub use_system_font: Option<bool>,
    /// Whether long lines wrap.
    pub wrap_text: Option<bool>,
    /// How many columns a tab spans.
    pub tab_width: Option<Width>,
    /// Whether the overview map is shown.
    pub show_map: Option<bool>,
    /// Whether the blueprint grid is drawn behind the text.
    pub show_grid: Option<bool>,
    /// Whether the line of the cursor is highlighted.
    pub highlight_current_line: Option<bool>,
    /// Whether a new line takes the indentation of the line before it.
    pub auto_indent: Option<bool>,
    /// How wide one level of indentation is.
    pub indent_width: Option<IndentWidth>,
    /// Whether the bracket matching the one at the cursor is highlighted.
    pub highlight_matching_brackets: Option<bool>,
    /// Whether the document's last newline is kept out of sight and written
    /// when the document is saved.
    pub implicit_trailing_newline: Option<bool>,
}

/// Every setting of a page with its value: the person's preferences, and
/// what [`resolve`] answers.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each is a boolean key of GSettings' schema and a property of upstream's EditorPageSettings, which the record holds one for one"
)]
pub struct Settings {
    /// The font the page is shown in.
    pub custom_font: Font,
    /// The identifier of GtkSourceView's style scheme.
    pub style_scheme: String,
    /// The light or the dark variant of the style.
    pub style_variant: StyleVariant,
    /// Whether the Tab key and indentation insert spaces.
    pub insert_spaces_instead_of_tabs: bool,
    /// The column of the right margin.
    pub right_margin_position: MarginPosition,
    /// Whether line numbers are shown.
    pub show_line_numbers: bool,
    /// Whether the right margin is shown.
    pub show_right_margin: bool,
    /// Whether the system's monospace font is used.
    pub use_system_font: bool,
    /// Whether long lines wrap.
    pub wrap_text: bool,
    /// How many columns a tab spans.
    pub tab_width: Width,
    /// Whether the overview map is shown.
    pub show_map: bool,
    /// Whether the blueprint grid is drawn behind the text.
    pub show_grid: bool,
    /// Whether the line of the cursor is highlighted.
    pub highlight_current_line: bool,
    /// Whether a new line takes the indentation of the line before it.
    pub auto_indent: bool,
    /// How wide one level of indentation is.
    pub indent_width: IndentWidth,
    /// Whether the bracket matching the one at the cursor is highlighted.
    pub highlight_matching_brackets: bool,
    /// Whether the document's last newline is kept out of sight and written
    /// when the document is saved.
    pub implicit_trailing_newline: bool,
}

impl Default for Settings {
    /// The preferences as data/org.gnome.TextEditor.gschema.xml installs
    /// them, and `implicit-trailing-newline` as `EditorPageSettings` starts
    /// it.
    fn default() -> Self {
        Self {
            custom_font: Font::System,
            style_scheme: "Adwaita".to_owned(),
            style_variant: StyleVariant::Follow,
            insert_spaces_instead_of_tabs: false,
            right_margin_position: MarginPosition(80),
            show_line_numbers: false,
            show_right_margin: false,
            use_system_font: true,
            wrap_text: true,
            tab_width: Width(8),
            show_map: false,
            show_grid: false,
            highlight_current_line: false,
            auto_indent: true,
            indent_width: IndentWidth::TabWidth,
            highlight_matching_brackets: true,
            implicit_trailing_newline: true,
        }
    }
}

/// Which layer answered a setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Source {
    /// What the person chose for the page.
    Page,
    /// A modeline of the document.
    Modeline,
    /// An `.editorconfig` file above the document.
    EditorConfig,
    /// The defaults of the document's language.
    Language,
    /// The person's preferences.
    Preferences,
}

impl Source {
    /// The word the layer is named with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Page => "page",
            Self::Modeline => "modeline",
            Self::EditorConfig => "editorconfig",
            Self::Language => "language",
            Self::Preferences => "preferences",
        }
    }
}

/// For every setting, the layer that answered it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Sources {
    /// Who answered the font.
    pub custom_font: Source,
    /// Who answered the style scheme.
    pub style_scheme: Source,
    /// Who answered the style variant.
    pub style_variant: Source,
    /// Who answered whether spaces are inserted.
    pub insert_spaces_instead_of_tabs: Source,
    /// Who answered the margin's column.
    pub right_margin_position: Source,
    /// Who answered whether line numbers are shown.
    pub show_line_numbers: Source,
    /// Who answered whether the margin is shown.
    pub show_right_margin: Source,
    /// Who answered whether the system's font is used.
    pub use_system_font: Source,
    /// Who answered whether lines wrap.
    pub wrap_text: Source,
    /// Who answered the tab width.
    pub tab_width: Source,
    /// Who answered whether the map is shown.
    pub show_map: Source,
    /// Who answered whether the grid is drawn.
    pub show_grid: Source,
    /// Who answered whether the cursor's line is highlighted.
    pub highlight_current_line: Source,
    /// Who answered whether new lines are indented.
    pub auto_indent: Source,
    /// Who answered the indent width.
    pub indent_width: Source,
    /// Who answered whether matching brackets are highlighted.
    pub highlight_matching_brackets: Source,
    /// Who answered whether the last newline is implicit.
    pub implicit_trailing_newline: Source,
}

/// The layers above the preferences, in upstream's order of precedence.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Layers {
    /// What the person chose for this page in its properties panel, which
    /// no other layer overrides.
    pub page: Layer,
    /// What the document's modelines say.
    pub modeline: Layer,
    /// What the `.editorconfig` files above the document say.
    pub editorconfig: Layer,
    /// The defaults of the document's language.
    pub language: Layer,
}

/// A page's settings, each with the layer that answered it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolution {
    /// The value of every setting.
    pub settings: Settings,
    /// The layer each came from.
    pub sources: Sources,
}

/// The settings of a page: for each, the first of the layers that answers
/// it, and the preferences where none does. The modeline, `.editorconfig`
/// and language layers take part only while `discover_settings` is on, as
/// upstream adds their providers only then
/// (`editor_page_settings_changed_discover_settings_cb`).
#[must_use]
pub fn resolve(layers: &Layers, discover_settings: bool, preferences: &Settings) -> Resolution {
    let mut asked = vec![(Source::Page, &layers.page)];
    if discover_settings {
        asked.extend([
            (Source::Modeline, &layers.modeline),
            (Source::EditorConfig, &layers.editorconfig),
            (Source::Language, &layers.language),
        ]);
    }
    Resolution {
        settings: answers(&asked, preferences),
        sources: sources(&asked),
    }
}

/// The value of every setting: the first answer of the layers asked, or
/// the preference.
fn answers(asked: &[(Source, &Layer)], preferences: &Settings) -> Settings {
    Settings {
        custom_font: first(asked, &preferences.custom_font, |layer| {
            layer.custom_font.as_ref()
        }),
        style_scheme: first(asked, &preferences.style_scheme, |layer| {
            layer.style_scheme.as_ref()
        }),
        style_variant: first(asked, &preferences.style_variant, |layer| {
            layer.style_variant.as_ref()
        }),
        insert_spaces_instead_of_tabs: first(
            asked,
            &preferences.insert_spaces_instead_of_tabs,
            |layer| layer.insert_spaces_instead_of_tabs.as_ref(),
        ),
        right_margin_position: first(asked, &preferences.right_margin_position, |layer| {
            layer.right_margin_position.as_ref()
        }),
        show_line_numbers: first(asked, &preferences.show_line_numbers, |layer| {
            layer.show_line_numbers.as_ref()
        }),
        show_right_margin: first(asked, &preferences.show_right_margin, |layer| {
            layer.show_right_margin.as_ref()
        }),
        use_system_font: first(asked, &preferences.use_system_font, |layer| {
            layer.use_system_font.as_ref()
        }),
        wrap_text: first(asked, &preferences.wrap_text, |layer| {
            layer.wrap_text.as_ref()
        }),
        tab_width: first(asked, &preferences.tab_width, |layer| {
            layer.tab_width.as_ref()
        }),
        show_map: first(asked, &preferences.show_map, |layer| {
            layer.show_map.as_ref()
        }),
        show_grid: first(asked, &preferences.show_grid, |layer| {
            layer.show_grid.as_ref()
        }),
        highlight_current_line: first(asked, &preferences.highlight_current_line, |layer| {
            layer.highlight_current_line.as_ref()
        }),
        auto_indent: first(asked, &preferences.auto_indent, |layer| {
            layer.auto_indent.as_ref()
        }),
        indent_width: first(asked, &preferences.indent_width, |layer| {
            layer.indent_width.as_ref()
        }),
        highlight_matching_brackets: first(
            asked,
            &preferences.highlight_matching_brackets,
            |layer| layer.highlight_matching_brackets.as_ref(),
        ),
        implicit_trailing_newline: first(asked, &preferences.implicit_trailing_newline, |layer| {
            layer.implicit_trailing_newline.as_ref()
        }),
    }
}

/// The layer every setting comes from.
fn sources(asked: &[(Source, &Layer)]) -> Sources {
    Sources {
        custom_font: source(asked, |layer| layer.custom_font.is_some()),
        style_scheme: source(asked, |layer| layer.style_scheme.is_some()),
        style_variant: source(asked, |layer| layer.style_variant.is_some()),
        insert_spaces_instead_of_tabs: source(asked, |layer| {
            layer.insert_spaces_instead_of_tabs.is_some()
        }),
        right_margin_position: source(asked, |layer| layer.right_margin_position.is_some()),
        show_line_numbers: source(asked, |layer| layer.show_line_numbers.is_some()),
        show_right_margin: source(asked, |layer| layer.show_right_margin.is_some()),
        use_system_font: source(asked, |layer| layer.use_system_font.is_some()),
        wrap_text: source(asked, |layer| layer.wrap_text.is_some()),
        tab_width: source(asked, |layer| layer.tab_width.is_some()),
        show_map: source(asked, |layer| layer.show_map.is_some()),
        show_grid: source(asked, |layer| layer.show_grid.is_some()),
        highlight_current_line: source(asked, |layer| layer.highlight_current_line.is_some()),
        auto_indent: source(asked, |layer| layer.auto_indent.is_some()),
        indent_width: source(asked, |layer| layer.indent_width.is_some()),
        highlight_matching_brackets: source(asked, |layer| {
            layer.highlight_matching_brackets.is_some()
        }),
        implicit_trailing_newline: source(asked, |layer| layer.implicit_trailing_newline.is_some()),
    }
}

/// One setting: the answer of the first layer asked that gives one, or
/// the preference.
fn first<T: Clone>(
    asked: &[(Source, &Layer)],
    preference: &T,
    answer: impl Fn(&Layer) -> Option<&T>,
) -> T {
    asked
        .iter()
        .find_map(|(_, layer)| answer(layer))
        .unwrap_or(preference)
        .clone()
}

/// The first layer asked that answers a setting, or the preferences.
fn source(asked: &[(Source, &Layer)], answers: impl Fn(&Layer) -> bool) -> Source {
    asked
        .iter()
        .find(|(_, layer)| answers(layer))
        .map_or(Source::Preferences, |(source, _)| *source)
}
