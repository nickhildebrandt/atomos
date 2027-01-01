// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-preferences-dialog.c`, `src/editor-utils.c`;
//! ported to Rust on libadwaita's rows, the scheme chooser and the grid dropped and the
//! font's CSS written as CSS spells it.
//!
//! The preferences: a sample of the text, the font, what the view shows,
//! line wrap, indentation and behaviour, each written to the settings at
//! once (GNOME Text Editor's `EditorPreferencesDialog`,
//! `src/editor-preferences-dialog.c`, with its rows `EditorPreferencesFont`,
//! `-Spin` and `-Switch`, whose places libadwaita's rows take).
//!
//! The sample is drawn in the font and line height chosen through a
//! stylesheet on the display, of the sample's own class, while the dialog
//! is open (upstream gave the view a provider of its own through the
//! deprecated `GtkStyleContext`), and in the scheme the pages are drawn in,
//! which the desktop's style chooses ([`crate::style`]). Upstream's chooser
//! of style schemes, its installing of a scheme file dropped on the dialog
//! and its grid pattern are dropped: no app of the atomos Desktop sets its
//! own colour scheme (the owner, 2026-12-20), and the grid is decoration
//! with no function.
//!
//! What the port mends:
//! - the switch of the custom font is named for assistive technology by its
//!   row's title (#79);
//! - the font's CSS names a font's style (italic, oblique) and its
//!   variant, which upstream confused, writes the stretches upstream
//!   misspelt (`untra-condensed`), keeps a size's fraction and an absolute
//!   size, quotes each family of a list, and escapes a family's quotes;
//! - the handlers on the settings and on libadwaita's style manager are
//!   undone when the dialog goes.
//!
//! The spell-checking row is not ported (docs/desktop/ports/text-editor.md).

mod imp;

use std::fmt::Write as _;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_journal::Priority;
use atomos_journal::message::text_editor::TEXT_EDITOR_FONT_NOT_CHOSEN;
use gtk::pango;
use sourceview5::prelude::*;

use crate::messages::{self, translated};
use crate::settings::keys;
use crate::style;

/// The samples of the languages that have one, the first shown where the
/// document's language has none (upstream's `lang_previews`, code, which is
/// not translated).
const SAMPLES: [(&str, &str); 4] = [
    (
        "markdown",
        "# Markdown\n \
         1. Numbered Lists\n \
         * Unnumbered and [Links](https://gnome.org)\n \
         * `Preformatted Text`\n \
         * _Emphasis_ or *Emphasis* **Combined**\n\
         > Block quotes too!",
    ),
    (
        "c",
        "#include <stdio.h>\n\
         #define EXIT_SUCCESS 0\n\
         static const struct { int i; double d; char c; } alias;\n\
         int main (int argc, char *argv[]) {\n  \
         printf (\"Hello, World! %d %f\\n\", 1, 2.0);\n  \
         return EXIT_SUCCESS; /* comment */\n\
         }",
    ),
    (
        "python3",
        "from gi.repository import GObject, Gtk\n\
         class MyObject(GObject.Object):\n    \
         def __init__(self, *args, **kwargs):\n        \
         super().__init__(*args, **kwargs)\n",
    ),
    (
        "js",
        "/* JavaScript */\n\
         const { GLib, Gtk } = imports.gi;\n\
         var MyObject = class MyObject extends GLib.Object {\n    \
         constructor(params = {}) {\n      \
         super();\n      \
         this._field = null;\n    \
         }\n\
         }",
    ),
];

/// The line of the sample the cursor is put on.
const SAMPLE_LINE: i32 = 3;

glib::wrapper! {
    /// The preferences dialog.
    pub struct Preferences(ObjectSubclass<imp::Preferences>)
        @extends adw::PreferencesDialog, adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

/// Opens the preferences over `parent`, writing `settings`; the sample is
/// of `language`, the shown document's, where the dialog has a sample of
/// it.
pub fn show(
    parent: &impl IsA<gtk::Widget>,
    settings: &gio::Settings,
    language: Option<&sourceview5::Language>,
) {
    Preferences::new(settings, language).present(Some(parent));
}

#[gtk::template_callbacks]
impl Preferences {
    /// The preferences of `settings`, the sample of `language`.
    #[must_use]
    pub fn new(settings: &gio::Settings, language: Option<&sourceview5::Language>) -> Self {
        let dialog: Self = glib::Object::new();
        let imp = dialog.imp();
        let _ = imp.settings.set(settings.clone());
        gtk::style_context_add_provider_for_display(
            &dialog.display(),
            &imp.provider,
            gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
        );
        dialog.bind(settings);
        dialog.show_sample(language);
        dialog.follow(settings);
        dialog
    }

    /// The settings the dialog writes.
    fn settings(&self) -> Option<&gio::Settings> {
        self.imp().settings.get()
    }

    /// Binds every row, and the sample, to its setting.
    fn bind(&self, settings: &gio::Settings) {
        let imp = self.imp();
        settings
            .bind(keys::USE_SYSTEM_FONT, &*imp.use_custom_font, "active")
            .invert_boolean()
            .build();
        settings
            .bind(keys::CUSTOM_FONT, &*imp.custom_font, "title")
            .get_only()
            .build();
        let switches = [
            (keys::SHOW_LINE_NUMBERS, &imp.show_line_numbers),
            (keys::HIGHLIGHT_CURRENT_LINE, &imp.highlight_current_line),
            (keys::SHOW_MAP, &imp.show_map),
            (keys::SHOW_RIGHT_MARGIN, &imp.show_right_margin),
            (keys::WRAP_TEXT, &imp.wrap_text),
            (keys::AUTO_INDENT, &imp.auto_indent),
            (keys::DISCOVER_SETTINGS, &imp.discover_settings),
            (
                keys::TRIM_TRAILING_WHITESPACE,
                &imp.trim_trailing_whitespace,
            ),
            (keys::AUTOSAVE, &imp.autosave),
            (keys::RESTORE_SESSION, &imp.restore_session),
        ];
        for (key, row) in switches {
            settings.bind(key, &**row, "active").build();
        }
        for (key, property) in [
            (keys::HIGHLIGHT_CURRENT_LINE, "highlight-current-line"),
            (keys::SHOW_RIGHT_MARGIN, "show-right-margin"),
            (keys::SHOW_LINE_NUMBERS, "show-line-numbers"),
        ] {
            settings
                .bind(key, &*imp.source_view, property)
                .get_only()
                .build();
        }
        // Each spin row takes its key's range from the schema, before its
        // value; the indent width from one, its -1 standing for the tab
        // width.
        let ranged = [
            (keys::RIGHT_MARGIN_POSITION, &imp.right_margin, None),
            (keys::TAB_WIDTH, &imp.tab_width, None),
            (keys::INDENT_WIDTH, &imp.indent_width, Some(1.0)),
        ]
        .into_iter()
        .filter_map(|(key, row, from)| {
            let (lowest, highest) = range(settings, key)?;
            Some((row, from.unwrap_or(lowest), highest))
        });
        for (row, lowest, highest) in ranged {
            row.set_range(lowest, highest);
        }
        for (key, row) in [
            (keys::RIGHT_MARGIN_POSITION, &imp.right_margin),
            (keys::TAB_WIDTH, &imp.tab_width),
        ] {
            settings.bind(key, &**row, "value").build();
        }
        let characters =
            gtk::StringList::new(&[&translated(messages::SPACE), &translated(messages::TAB)]);
        imp.character_row.set_model(Some(&characters));
        settings
            .bind(keys::INDENT_STYLE, &*imp.character_row, "selected")
            .mapping(|variant, _| Some(indent_position(variant.str()?).to_value()))
            .set_mapping(|value, _| Some(indent_style(value.get::<u32>().ok()?).to_variant()))
            .build();
        // The switch of the custom font sits in its row's suffix, where no
        // label names it; it is named by the row's title (#79): an
        // accessible property, which no binding reaches (R4.5).
        let title = mnemonic_free(&imp.custom_font_row.title());
        imp.use_custom_font
            .update_property(&[gtk::accessible::Property::Label(&title)]);
        self.show_indent_width(settings);
        self.style_sample(settings);
    }

    /// Follows the settings the dialog shows through code rather than a
    /// binding, and the style libadwaita draws, whose scheme the sample is
    /// drawn in.
    fn follow(&self, settings: &gio::Settings) {
        let imp = self.imp();
        let mut handlers = Vec::new();
        for key in [keys::CUSTOM_FONT, keys::USE_SYSTEM_FONT, keys::LINE_HEIGHT] {
            handlers.push(settings.connect_changed(
                Some(key),
                glib::clone!(
                    #[weak(rename_to = dialog)]
                    self,
                    move |settings, _| dialog.style_sample(settings)
                ),
            ));
        }
        for key in [keys::INDENT_WIDTH, keys::TAB_WIDTH] {
            handlers.push(settings.connect_changed(
                Some(key),
                glib::clone!(
                    #[weak(rename_to = dialog)]
                    self,
                    move |settings, _| dialog.show_indent_width(settings)
                ),
            ));
        }
        imp.settings_handlers.replace(handlers);
        let drawn = glib::clone!(
            #[weak(rename_to = dialog)]
            self,
            move || dialog
                .imp()
                .buffer
                .set_style_scheme(style::scheme().as_ref())
        );
        drawn();
        imp.style_handlers
            .replace(style::connect_changed(drawn).into());
    }

    /// Shows the sample of `language`, or the first sample where the
    /// dialog has none of it, with the cursor on its fourth line.
    fn show_sample(&self, language: Option<&sourceview5::Language>) {
        let buffer = &self.imp().buffer;
        let (language, text) = sample(language);
        buffer.set_text(text);
        buffer.set_language(language.as_ref());
        buffer.set_highlight_syntax(language.is_some());
        // Every sample has more lines than that.
        let mut iter = buffer.start_iter();
        iter.forward_lines(SAMPLE_LINE);
        buffer.select_range(&iter, &iter);
    }

    /// Draws the sample in the font and line height chosen: the font only
    /// where it is the person's own, the view's monospace font else.
    fn style_sample(&self, settings: &gio::Settings) {
        let font = (!settings.boolean(keys::USE_SYSTEM_FONT))
            .then(|| pango::FontDescription::from_string(&settings.string(keys::CUSTOM_FONT)));
        self.imp().provider.load_from_string(&sample_css(
            font.as_ref(),
            settings.double(keys::LINE_HEIGHT),
        ));
    }

    /// Shows the indent width: the tab width where the setting follows it.
    fn show_indent_width(&self, settings: &gio::Settings) {
        let imp = self.imp();
        if imp.changing_indent_width.get() {
            return;
        }
        let shown = shown_indent_width(
            settings.int(keys::INDENT_WIDTH),
            settings.uint(keys::TAB_WIDTH),
        );
        imp.changing_indent_width.set(true);
        imp.indent_width.set_value(f64::from(shown));
        imp.changing_indent_width.set(false);
    }

    /// Writes the indent width shown: `-1`, following the tab width, where
    /// it is the tab width.
    #[template_callback]
    fn indent_width_changed(&self, #[rest] _values: &[glib::Value]) {
        let imp = self.imp();
        let Some(settings) = self.settings() else {
            return;
        };
        if imp.changing_indent_width.get() {
            return;
        }
        let stored = stored_indent_width(
            columns(imp.indent_width.value()),
            settings.uint(keys::TAB_WIDTH),
        );
        imp.changing_indent_width.set(true);
        if let Err(error) = settings.set_int(keys::INDENT_WIDTH, stored) {
            atomos_journal::desktop::setting_not_written(
                &mut atomos_journal::Process,
                format_args!(
                    "the indent width, {}, could not be written: {}",
                    keys::INDENT_WIDTH,
                    atomos_desktop_kit::journal::said(&error)
                ),
            );
        }
        imp.changing_indent_width.set(false);
    }

    /// The custom font's row was activated: GTK's font dialog chooses the
    /// font, which is written to the settings.
    #[template_callback]
    fn choose_font(&self, #[rest] _values: &[glib::Value]) {
        let Some(settings) = self.settings().cloned() else {
            return;
        };
        let window = self.root().and_downcast::<gtk::Window>();
        let initial = pango::FontDescription::from_string(&settings.string(keys::CUSTOM_FONT));
        let dialog = gtk::FontDialog::new();
        dialog.set_modal(true);
        glib::spawn_future_local(async move {
            match dialog
                .choose_font_future(window.as_ref(), Some(&initial))
                .await
            {
                Ok(font) => {
                    if let Err(error) = settings.set_string(keys::CUSTOM_FONT, &font.to_str()) {
                        atomos_journal::desktop::setting_not_written(
                            &mut atomos_journal::Process,
                            format_args!(
                                "the font, {}, could not be written: {}",
                                keys::CUSTOM_FONT,
                                atomos_desktop_kit::journal::said(&error)
                            ),
                        );
                    }
                }
                Err(error)
                    if error.matches(gtk::DialogError::Dismissed)
                        || error.matches(gtk::DialogError::Cancelled) => {}
                Err(error) => {
                    atomos_journal::say(
                        Priority::Warning,
                        &TEXT_EDITOR_FONT_NOT_CHOSEN,
                        format_args!(
                            "a font could not be chosen: {}",
                            atomos_desktop_kit::journal::said(&error)
                        ),
                    );
                }
            }
        });
    }
}

/// The language of the sample shown for `language` and its text: the
/// language's own sample, else the first.
fn sample(
    language: Option<&sourceview5::Language>,
) -> (Option<sourceview5::Language>, &'static str) {
    let identifier = language.map(sourceview5::Language::id);
    match sample_of(identifier.as_ref().map(glib::GString::as_str)) {
        (_, text, true) => (language.cloned(), text),
        (first, text, false) => (
            sourceview5::LanguageManager::default().language(first),
            text,
        ),
    }
}

/// The sample of the language `identifier`: the language's identifier, its
/// text, and whether it is the language's own rather than the first.
fn sample_of(identifier: Option<&str>) -> (&'static str, &'static str, bool) {
    SAMPLES
        .iter()
        .find(|(known, _)| Some(*known) == identifier)
        .map_or((SAMPLES[0].0, SAMPLES[0].1, false), |(known, text)| {
            (*known, *text, true)
        })
}

/// The range of the integer or real key `key` of `settings`' schema.
fn range(settings: &gio::Settings, key: &str) -> Option<(f64, f64)> {
    let schema = settings.settings_schema()?;
    if !schema.has_key(key) {
        return None;
    }
    // The `v` of the range's `(sv)` is unboxed in the reading of the pair.
    let (kind, values) = schema.key(key).range().get::<(String, glib::Variant)>()?;
    if kind != "range" {
        return None;
    }
    values
        .get::<(u32, u32)>()
        .map(|(lowest, highest)| (f64::from(lowest), f64::from(highest)))
        .or_else(|| {
            values
                .get::<(i32, i32)>()
                .map(|(lowest, highest)| (f64::from(lowest), f64::from(highest)))
        })
        .or_else(|| values.get::<(f64, f64)>())
}

/// The row of the character row for the `indent-style` nick: spaces
/// first, as upstream lists them.
fn indent_position(nick: &str) -> u32 {
    u32::from(nick != "space")
}

/// The `indent-style` nick of the character row's row.
fn indent_style(position: u32) -> &'static str {
    if position == 0 { "space" } else { "tab" }
}

/// The indent width shown for the setting `indent`: the tab width `tab`
/// where the setting follows it (`-1`, or any width that is not one).
fn shown_indent_width(indent: i32, tab: u32) -> u32 {
    u32::try_from(indent)
        .ok()
        .filter(|width| *width > 0)
        .unwrap_or(tab)
}

/// The `indent-width` setting for the width `shown`: `-1`, following the
/// tab width, where it is the tab width `tab`.
fn stored_indent_width(shown: u32, tab: u32) -> i32 {
    if shown == tab {
        -1
    } else {
        i32::try_from(shown).unwrap_or(i32::MAX)
    }
}

/// A spin row's value as the whole columns it counts.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a spin row of whole, positive columns, clamped to them"
)]
fn columns(value: f64) -> u32 {
    value.round().clamp(0.0, f64::from(u32::MAX)) as u32
}

/// A title with its mnemonic's underscores taken out, as it is said: `_`
/// before a letter goes, `__` is one underscore.
fn mnemonic_free(title: &str) -> String {
    let mut free = String::with_capacity(title.len());
    let mut characters = title.chars();
    while let Some(character) = characters.next() {
        if character == '_' {
            if let Some(next) = characters.next() {
                free.push(next);
            }
        } else {
            free.push(character);
        }
    }
    free
}

/// The sample's stylesheet: the font where one is given, and the line
/// height.
fn sample_css(font: Option<&pango::FontDescription>, line_height: f64) -> String {
    let font = font.map_or_else(String::new, |font| format!("  {}\n", font_css(font)));
    format!("textview.font-preview {{\n{font}  line-height: {line_height};\n}}\n")
}

/// A font as CSS declarations: each field the description sets, which
/// for a description read from text is every field but the variations and
/// gravity (upstream's `_editor_font_description_to_css`, `src/editor-utils.c`).
#[must_use]
pub fn font_css(font: &pango::FontDescription) -> String {
    // Writing to a `String` cannot fail.
    let fields = font.set_fields();
    let mut css = String::new();
    if fields.contains(pango::FontMask::FAMILY)
        && let Some(family) = font.family()
    {
        let families: Vec<String> = family
            .split(',')
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(quoted)
            .collect();
        let _ = write!(css, "font-family: {};", families.join(", "));
    }
    if fields.contains(pango::FontMask::STYLE) {
        let _ = write!(css, "font-style: {};", nick(&font.style().to_value()));
    }
    if fields.contains(pango::FontMask::VARIANT) {
        let variant = nick(&font.variant().to_value());
        // Pango's `title-caps` is CSS's `titling-caps`; the rest are alike.
        let variant = if variant == "title-caps" {
            "titling-caps"
        } else {
            variant.as_str()
        };
        let _ = write!(css, "font-variant-caps: {variant};");
    }
    if fields.contains(pango::FontMask::WEIGHT) {
        let weight = glib::translate::IntoGlib::into_glib(font.weight()).clamp(1, 1000);
        let _ = write!(css, "font-weight: {weight};");
    }
    if fields.contains(pango::FontMask::STRETCH) {
        let _ = write!(css, "font-stretch: {};", nick(&font.stretch().to_value()));
    }
    if fields.contains(pango::FontMask::SIZE) {
        let size = f64::from(font.size()) / f64::from(pango::SCALE);
        let unit = if font.is_size_absolute() { "px" } else { "pt" };
        let _ = write!(css, "font-size: {size}{unit};");
    }
    css
}

/// A family's name as a CSS string, its quotes and backslashes escaped.
fn quoted(name: &str) -> String {
    let mut quoted = String::with_capacity(name.len() + 2);
    quoted.push('"');
    for character in name.chars() {
        if matches!(character, '"' | '\\') {
            quoted.push('\\');
        }
        quoted.push(character);
    }
    quoted.push('"');
    quoted
}

/// The nick of an enumeration's value, which Pango's enumerations share
/// with CSS's keywords.
fn nick(value: &glib::Value) -> String {
    glib::EnumValue::from_value(value)
        .map_or_else(String::new, |(_, value)| value.nick().to_owned())
}

#[cfg(test)]
mod tests {
    use gtk::pango;

    use super::{
        SAMPLES, columns, font_css, indent_position, indent_style, keys, mnemonic_free, quoted,
        range, sample_css, sample_of, shown_indent_width, stored_indent_width,
    };

    #[test]
    fn the_sample_is_the_languages_own_else_markdowns() {
        assert_eq!(sample_of(Some("c")).0, "c");
        assert!(sample_of(Some("c")).2);
        assert_eq!(sample_of(Some("rust")).0, "markdown");
        assert!(!sample_of(None).2);
        assert!(sample_of(None).1.starts_with("# Markdown"));
        assert!(SAMPLES.iter().all(|(_, text)| text.is_ascii()));
        assert_eq!(
            SAMPLES[1].1.lines().nth(4),
            Some("  printf (\"Hello, World! %d %f\\n\", 1, 2.0);")
        );
    }

    #[test]
    fn the_character_row_lists_spaces_first() {
        assert_eq!(indent_position("space"), 0);
        assert_eq!(indent_position("tab"), 1);
        assert_eq!(indent_style(0), "space");
        assert_eq!(indent_style(1), "tab");
        assert_eq!(indent_style(7), "tab");
    }

    #[test]
    fn an_indent_width_follows_the_tab_width_where_it_is_one() {
        assert_eq!(shown_indent_width(-1, 8), 8);
        assert_eq!(shown_indent_width(0, 4), 4);
        assert_eq!(shown_indent_width(2, 8), 2);
        assert_eq!(stored_indent_width(8, 8), -1);
        assert_eq!(stored_indent_width(2, 8), 2);
        assert_eq!(stored_indent_width(u32::MAX, 8), i32::MAX);
    }

    #[test]
    fn a_spin_value_counts_whole_columns() {
        assert_eq!(columns(3.4), 3);
        assert_eq!(columns(3.6), 4);
        assert_eq!(columns(-2.0), 0);
    }

    #[test]
    fn a_mnemonic_is_taken_out_of_a_title() {
        assert_eq!(mnemonic_free("Custom _Font"), "Custom Font");
        assert_eq!(mnemonic_free("snake__case"), "snake_case");
        assert_eq!(mnemonic_free("trailing_"), "trailing");
    }

    #[test]
    fn a_font_is_written_as_css() {
        let font =
            pango::FontDescription::from_string("Source Code Pro Bold Italic Condensed 10.5");
        assert_eq!(
            font_css(&font),
            "font-family: \"Source Code Pro\";font-style: italic;font-variant-caps: normal;\
             font-weight: 700;font-stretch: condensed;font-size: 10.5pt;"
        );
    }

    #[test]
    fn a_font_list_is_quoted_name_by_name() {
        let font = pango::FontDescription::from_string("Fira Code,Noto Sans Mono, 12");
        assert_eq!(
            font_css(&font),
            "font-family: \"Fira Code\", \"Noto Sans Mono\";font-style: normal;\
             font-variant-caps: normal;font-weight: 400;font-stretch: normal;font-size: 12pt;"
        );
    }

    #[test]
    fn a_family_cannot_leave_its_string() {
        assert_eq!(quoted("a\"b\\c"), "\"a\\\"b\\\\c\"");
    }

    #[test]
    fn small_capitals_an_absolute_size_and_a_variant_are_kept() {
        let mut font = pango::FontDescription::new();
        font.set_variant(pango::Variant::SmallCaps);
        font.set_absolute_size(14.0 * f64::from(pango::SCALE));
        assert_eq!(
            font_css(&font),
            "font-variant-caps: small-caps;font-size: 14px;"
        );
        let mut font = pango::FontDescription::new();
        font.set_stretch(pango::Stretch::UltraCondensed);
        assert_eq!(font_css(&font), "font-stretch: ultra-condensed;");
    }

    #[test]
    fn pango_s_title_capitals_are_css_s_titling_capitals() {
        let font = pango::FontDescription::from_string("Sans Title-Caps 10");
        assert!(
            font_css(&font).contains("font-variant-caps: titling-caps;"),
            "{}",
            font_css(&font)
        );
    }

    /// The program's settings, of the schema compiled into the tests'
    /// fixture, kept in memory.
    fn settings() -> gio::Settings {
        let source = gio::SettingsSchemaSource::from_directory(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/settings"),
            None,
            true,
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let schema = source
            .lookup(crate::settings::SCHEMA.word(), false)
            .unwrap_or_else(|| panic!("the fixture has no schema"));
        gio::Settings::new_full(&schema, Some(&gio::memory_settings_backend_new()), None)
    }

    #[test]
    fn a_range_is_read_from_the_schema_of_any_number() {
        let settings = settings();
        assert_eq!(range(&settings, keys::TAB_WIDTH), Some((1.0, 32.0)));
        assert_eq!(range(&settings, keys::INDENT_WIDTH), Some((-1.0, 32.0)));
        assert_eq!(range(&settings, keys::LINE_HEIGHT), Some((0.5, 10.0)));
        assert_eq!(
            range(&settings, keys::CUSTOM_FONT),
            None,
            "a type, no range"
        );
        assert_eq!(range(&settings, "no-such-key"), None);
    }

    #[test]
    fn the_sample_has_the_font_only_where_one_is_given() {
        assert_eq!(
            sample_css(None, 1.2),
            "textview.font-preview {\n  line-height: 1.2;\n}\n"
        );
        let font = pango::FontDescription::from_string("Monospace 11");
        assert_eq!(
            sample_css(Some(&font), 1.5),
            "textview.font-preview {\n  font-family: \"Monospace\";font-style: normal;\
             font-variant-caps: normal;font-weight: 400;font-stretch: normal;font-size: 11pt;\n  \
             line-height: 1.5;\n}\n"
        );
    }
}
