// SPDX-License-Identifier: GPL-3.0-or-later

//! A page's settings: the `ViewModel` the page's view and its properties
//! panel bind to (GNOME Text Editor 51.0's `EditorPageSettings` and its
//! providers, `src/editor-page-settings*.c`, `src/editor-*-settings-
//! provider.c`).
//!
//! Each setting is the first answer of the layers the model's
//! [`settings::resolve`] asks: what the person chose for this page, the
//! document's modelines, the `.editorconfig` files above it, its language's
//! defaults, and the preferences. Writing a property sets the person's
//! choice for the page. The modelines are read again a moment after the
//! text changes, and the `.editorconfig` files whenever the document's file
//! changes, both without blocking.

use std::cell::{Cell, OnceCell, RefCell};
use std::path::PathBuf;
use std::sync::LazyLock;
use std::time::Duration;

use atomos_journal::message::desktop::APP_WORK_PANICKED;
use atomos_journal::message::text_editor::TEXT_EDITOR_EDITORCONFIG_NOT_READ;
use atomos_journal::{Journal, Priority};
use atomos_text_editor_model::modeline::{self, Modeline};
use atomos_text_editor_model::settings::{
    self, Font, IndentWidth, Layer, Layers, MarginPosition, Resolution, Settings, Source, Width,
};
use atomos_text_editor_model::{defaults, editorconfig};
use glib::subclass::prelude::*;
use gtk::prelude::*;
use sourceview5::prelude::*;

use crate::consent::Consent;
use crate::document::Document;
use crate::settings::{IndentStyle, enumerated, keys};
use crate::style;

/// How long the text rests before its modelines are read again.
pub const MODELINE_PAUSE: Duration = Duration::from_millis(250);

/// The properties, by name, each a setting of the model's [`Settings`].
const PROPERTIES: [&str; 15] = [
    "custom-font",
    "use-system-font",
    "insert-spaces-instead-of-tabs",
    "right-margin-position",
    "show-line-numbers",
    "show-right-margin",
    "wrap-text",
    "tab-width",
    "show-map",
    "highlight-current-line",
    "auto-indent",
    "indent-width",
    "highlight-matching-brackets",
    "implicit-trailing-newline",
    "trim-trailing-whitespace",
];

mod imp {
    use glib::prelude::*;
    use glib::subclass::prelude::*;

    use super::{
        Cell, Document, Font, IndentWidth, Layers, LazyLock, MarginPosition, OnceCell, RefCell,
        Resolution, Width, WrittenWith,
    };

    /// The page settings' subclass.
    #[derive(Debug, Default)]
    pub struct PageSettings {
        /// The preferences.
        pub(super) preferences: OnceCell<gio::Settings>,
        /// The document whose settings these are.
        pub(super) document: glib::WeakRef<Document>,
        /// The layers above the preferences.
        pub(super) layers: RefCell<Layers>,
        /// What the layers and preferences now answer.
        pub(super) resolution: RefCell<Option<Resolution>>,
        /// The pending read of the modelines.
        pub(super) modeline_timeout: RefCell<Option<glib::SourceId>>,
        /// How many reads of `.editorconfig` were started, so that one that
        /// ends after the next began is ignored.
        pub(super) editorconfig_reads: Cell<u64>,
        /// What the `.editorconfig` files say the document is written
        /// with.
        pub(super) written_with: Cell<WrittenWith>,
        /// The handlers on the document and the preferences.
        pub(super) handlers: RefCell<Vec<(glib::WeakRef<glib::Object>, glib::SignalHandlerId)>>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for PageSettings {
        const NAME: &'static str = "AtomosTextEditorPageSettings";
        type Type = super::PageSettings;
    }

    impl ObjectImpl for PageSettings {
        fn properties() -> &'static [glib::ParamSpec] {
            static PROPERTIES: LazyLock<Vec<glib::ParamSpec>> = LazyLock::new(|| {
                let boolean = |name: &str| {
                    glib::ParamSpecBoolean::builder(name)
                        .explicit_notify()
                        .build()
                };
                vec![
                    glib::ParamSpecString::builder("custom-font")
                        .explicit_notify()
                        .build(),
                    boolean("use-system-font"),
                    boolean("insert-spaces-instead-of-tabs"),
                    glib::ParamSpecUInt::builder("right-margin-position")
                        .minimum(MarginPosition::MINIMUM)
                        .maximum(MarginPosition::MAXIMUM)
                        .default_value(80)
                        .explicit_notify()
                        .build(),
                    boolean("show-line-numbers"),
                    boolean("show-right-margin"),
                    boolean("wrap-text"),
                    glib::ParamSpecUInt::builder("tab-width")
                        .minimum(Width::MINIMUM)
                        .maximum(Width::MAXIMUM)
                        .default_value(8)
                        .explicit_notify()
                        .build(),
                    boolean("show-map"),
                    boolean("highlight-current-line"),
                    boolean("auto-indent"),
                    glib::ParamSpecInt::builder("indent-width")
                        .minimum(-1)
                        .maximum(i32::try_from(Width::MAXIMUM).unwrap_or(32))
                        .default_value(-1)
                        .explicit_notify()
                        .build(),
                    boolean("highlight-matching-brackets"),
                    boolean("implicit-trailing-newline"),
                    boolean("trim-trailing-whitespace"),
                    // The font as Pango describes it, the system's resolved.
                    glib::ParamSpecString::builder("font").read_only().build(),
                ]
            });
            PROPERTIES.as_ref()
        }

        fn property(&self, _id: usize, pspec: &glib::ParamSpec) -> glib::Value {
            let settings = self.obj().settings();
            let font = |font: &Font| match font {
                Font::System => None,
                Font::Custom(font) => Some(font.clone()),
            };
            match pspec.name() {
                "custom-font" => font(&settings.custom_font).to_value(),
                "use-system-font" => settings.use_system_font.to_value(),
                "insert-spaces-instead-of-tabs" => {
                    settings.insert_spaces_instead_of_tabs.to_value()
                }
                "right-margin-position" => settings.right_margin_position.get().to_value(),
                "show-line-numbers" => settings.show_line_numbers.to_value(),
                "show-right-margin" => settings.show_right_margin.to_value(),
                "wrap-text" => settings.wrap_text.to_value(),
                "tab-width" => settings.tab_width.get().to_value(),
                "show-map" => settings.show_map.to_value(),
                "highlight-current-line" => settings.highlight_current_line.to_value(),
                "auto-indent" => settings.auto_indent.to_value(),
                "indent-width" => settings.indent_width.get().to_value(),
                "highlight-matching-brackets" => settings.highlight_matching_brackets.to_value(),
                "implicit-trailing-newline" => settings.implicit_trailing_newline.to_value(),
                "trim-trailing-whitespace" => settings.trim_trailing_whitespace.to_value(),
                _ => self.obj().font().to_value(),
            }
        }

        fn set_property(&self, _id: usize, value: &glib::Value, pspec: &glib::ParamSpec) {
            let mut layers = self.layers.borrow_mut();
            let page = &mut layers.page;
            let boolean = || value.get::<bool>().ok();
            match pspec.name() {
                "custom-font" => {
                    page.custom_font = value
                        .get::<Option<String>>()
                        .ok()
                        .flatten()
                        .map(Font::Custom);
                }
                "use-system-font" => page.use_system_font = boolean(),
                "insert-spaces-instead-of-tabs" => page.insert_spaces_instead_of_tabs = boolean(),
                "right-margin-position" => {
                    page.right_margin_position =
                        value.get::<u32>().ok().and_then(MarginPosition::new);
                }
                "show-line-numbers" => page.show_line_numbers = boolean(),
                "show-right-margin" => page.show_right_margin = boolean(),
                "wrap-text" => page.wrap_text = boolean(),
                "tab-width" => page.tab_width = value.get::<u32>().ok().and_then(Width::new),
                "show-map" => page.show_map = boolean(),
                "highlight-current-line" => page.highlight_current_line = boolean(),
                "auto-indent" => page.auto_indent = boolean(),
                "indent-width" => {
                    page.indent_width = value.get::<i32>().ok().and_then(IndentWidth::new);
                }
                "highlight-matching-brackets" => page.highlight_matching_brackets = boolean(),
                "implicit-trailing-newline" => page.implicit_trailing_newline = boolean(),
                // The last writable property: `trim-trailing-whitespace`
                // (`font` is read-only, and GObject writes no other).
                _ => page.trim_trailing_whitespace = boolean(),
            }
            drop(layers);
            self.obj().resolve();
        }

        fn dispose(&self) {
            if let Some(source) = self.modeline_timeout.take() {
                source.remove();
            }
            for (object, handler) in self.handlers.take() {
                if let Some(object) = object.upgrade() {
                    object.disconnect(handler);
                }
            }
        }
    }
}

glib::wrapper! {
    /// The settings of one page, each from the first layer that answers it.
    pub struct PageSettings(ObjectSubclass<imp::PageSettings>);
}

impl PageSettings {
    /// The settings of `document`'s page under the preferences `preferences`.
    #[must_use]
    pub fn new(preferences: &gio::Settings, document: &Document) -> Self {
        let page_settings: Self = glib::Object::new();
        let imp = page_settings.imp();
        let _ = imp.preferences.set(preferences.clone());
        imp.document.set(Some(document));
        let mut handlers = Vec::new();
        handlers.push((
            preferences.upcast_ref::<glib::Object>().downgrade(),
            preferences.connect_changed(
                None,
                glib::clone!(
                    #[weak]
                    page_settings,
                    move |_, _| page_settings.resolve()
                ),
            ),
        ));
        handlers.push((
            document.upcast_ref::<glib::Object>().downgrade(),
            document.connect_language_notify(glib::clone!(
                #[weak]
                page_settings,
                move |document| page_settings.language_changed(document)
            )),
        ));
        handlers.push((
            document.upcast_ref::<glib::Object>().downgrade(),
            document.connect_changed(glib::clone!(
                #[weak]
                page_settings,
                move |document| page_settings.text_changed(document)
            )),
        ));
        handlers.push((
            document.upcast_ref::<glib::Object>().downgrade(),
            document.connect_notify_local(
                Some("file"),
                glib::clone!(
                    #[weak]
                    page_settings,
                    move |_, _| page_settings.read_editorconfig()
                ),
            ),
        ));
        handlers.push((
            document.upcast_ref::<glib::Object>().downgrade(),
            document.connect_notify_local(
                Some("loading"),
                glib::clone!(
                    #[weak]
                    page_settings,
                    move |document, _| {
                        if !document.loading() {
                            page_settings.read_modelines(document);
                            page_settings.write_as_editorconfig_says(document);
                        }
                    }
                ),
            ),
        ));
        let style = adw::StyleManager::default();
        for handler in style::connect_changed(glib::clone!(
            #[weak]
            page_settings,
            move || page_settings.notify("font")
        )) {
            handlers.push((style.upcast_ref::<glib::Object>().downgrade(), handler));
        }
        imp.handlers.replace(handlers);
        page_settings.language_changed(document);
        page_settings.read_modelines(document);
        page_settings.read_editorconfig();
        page_settings
    }

    /// What every setting now is.
    #[must_use]
    pub fn settings(&self) -> Settings {
        self.imp().resolution.borrow().as_ref().map_or_else(
            || self.preferences(),
            |resolution| resolution.settings.clone(),
        )
    }

    /// Which layer answered the setting of property `name`.
    #[must_use]
    pub fn source(&self, name: &str) -> Option<Source> {
        let resolution = self.imp().resolution.borrow();
        let sources = resolution.as_ref()?.sources;
        Some(match name {
            "custom-font" => sources.custom_font,
            "use-system-font" => sources.use_system_font,
            "insert-spaces-instead-of-tabs" => sources.insert_spaces_instead_of_tabs,
            "right-margin-position" => sources.right_margin_position,
            "show-line-numbers" => sources.show_line_numbers,
            "show-right-margin" => sources.show_right_margin,
            "wrap-text" => sources.wrap_text,
            "tab-width" => sources.tab_width,
            "show-map" => sources.show_map,
            "highlight-current-line" => sources.highlight_current_line,
            "auto-indent" => sources.auto_indent,
            "indent-width" => sources.indent_width,
            "highlight-matching-brackets" => sources.highlight_matching_brackets,
            "implicit-trailing-newline" => sources.implicit_trailing_newline,
            "trim-trailing-whitespace" => sources.trim_trailing_whitespace,
            _ => return None,
        })
    }

    /// The font the page is drawn in, as Pango describes it: the person's,
    /// else the desktop's monospace font.
    #[must_use]
    pub fn font(&self) -> String {
        match self.settings().custom_font {
            Font::Custom(font) if !font.is_empty() => font,
            _ => style::system_font(),
        }
    }

    /// The preferences as the model's settings.
    fn preferences(&self) -> Settings {
        self.imp()
            .preferences
            .get()
            .map_or_else(Settings::default, preferences)
    }

    /// Resolves the settings again, and tells every property that changed.
    fn resolve(&self) {
        let imp = self.imp();
        let discover = imp
            .preferences
            .get()
            .is_some_and(|preferences| preferences.boolean(keys::DISCOVER_SETTINGS));
        let resolution = settings::resolve(&imp.layers.borrow(), discover, &self.preferences());
        let before = imp.resolution.replace(Some(resolution.clone()));
        let before = before.map(|before| before.settings);
        let frozen = self.freeze_notify();
        for name in PROPERTIES {
            if before
                .as_ref()
                .is_none_or(|before| changed(before, &resolution.settings, name))
            {
                self.notify(name);
            }
        }
        if before
            .as_ref()
            .is_none_or(|before| before.custom_font != resolution.settings.custom_font)
        {
            self.notify("font");
        }
        drop(frozen);
    }

    /// The document's language changed: its defaults are the language
    /// layer.
    fn language_changed(&self, document: &Document) {
        let language = document
            .language()
            .map(|language| language.id().to_string());
        self.imp().layers.borrow_mut().language = defaults::layer(language.as_deref());
        self.resolve();
    }

    /// The text changed: its modelines are read again once it rests.
    fn text_changed(&self, document: &Document) {
        if document.loading() {
            return;
        }
        let imp = self.imp();
        if let Some(source) = imp.modeline_timeout.take() {
            source.remove();
        }
        let document = document.downgrade();
        imp.modeline_timeout
            .replace(Some(glib::timeout_add_local_once(
                MODELINE_PAUSE,
                glib::clone!(
                    #[weak(rename_to = page_settings)]
                    self,
                    move || {
                        page_settings.imp().modeline_timeout.replace(None);
                        if let Some(document) = document.upgrade() {
                            page_settings.read_modelines(&document);
                        }
                    }
                ),
            )));
    }

    /// Reads the document's modelines: their settings are the modeline
    /// layer, and a language they name the document's.
    fn read_modelines(&self, document: &Document) {
        let line_count = usize::try_from(document.line_count()).unwrap_or(0);
        let [head, tail] = modeline::scanned_lines(line_count);
        // The lines scanned are lines of the document, each found.
        let found = head.chain(tail).filter_map(|index| {
            let line = i32::try_from(index).ok()?;
            Some((index, document.iter_at_line(line)?))
        });
        let mut lines = Vec::new();
        for (index, start) in found {
            let mut end = start;
            if !end.ends_line() {
                end.forward_to_line_end();
            }
            // A line longer than the model reads is passed over by it: it
            // is not copied out of the buffer.
            if usize::try_from(end.line_index()).unwrap_or(usize::MAX)
                > modeline::MAXIMUM_LINE_LENGTH
            {
                continue;
            }
            lines.push((index, document.text(&start, &end, true).to_string()));
        }
        let read = Modeline::of_lines(
            line_count,
            lines.iter().map(|(index, line)| (*index, line.as_str())),
        );
        if let Some(language) = &read.language {
            match language {
                modeline::Language::PlainText => {
                    if document.language().is_some() {
                        document.set_language(None::<&sourceview5::Language>);
                    }
                }
                modeline::Language::Identifier(identifier) => {
                    if let Some(language) =
                        sourceview5::LanguageManager::default().language(identifier)
                        && document.language().as_ref() != Some(&language)
                    {
                        document.set_language(Some(&language));
                    }
                }
            }
        }
        let changed = self.imp().layers.borrow().modeline != read.settings;
        if changed {
            self.imp().layers.borrow_mut().modeline = read.settings;
            self.resolve();
        }
    }

    /// Reads the `.editorconfig` files above the document's file, on a
    /// worker thread; the answer of a read the next one overtook is
    /// dropped.
    fn read_editorconfig(&self) {
        let imp = self.imp();
        imp.editorconfig_reads.set(imp.editorconfig_reads.get() + 1);
        let read = imp.editorconfig_reads.get();
        let document = imp.document.upgrade();
        let path = document
            .as_ref()
            .and_then(Document::file)
            .and_then(|file| file.path());
        let (Some(document), Some(path)) = (document, path) else {
            imp.layers.borrow_mut().editorconfig = Layer::default();
            imp.written_with.set(WrittenWith::default());
            self.resolve();
            return;
        };
        let weak = self.downgrade();
        glib::spawn_future_local(async move {
            let answer = gio::spawn_blocking(move || editorconfig_read(&path)).await;
            let (layer, written_with) = editorconfig_answered(answer, &mut atomos_journal::Process);
            // The answer of page settings gone, or of a read the next one
            // overtook, is dropped.
            let _ = weak
                .upgrade()
                .filter(|page_settings| page_settings.imp().editorconfig_reads.get() == read)
                .map(|page_settings| {
                    page_settings.took_editorconfig(&document, layer, written_with);
                });
        });
    }

    /// Takes what a read of the `.editorconfig` files found.
    fn took_editorconfig(&self, document: &Document, layer: Layer, written_with: WrittenWith) {
        let imp = self.imp();
        // Set while a read runs too, the read's end sets them again over
        // what it detected.
        imp.written_with.set(written_with);
        self.write_as_editorconfig_says(document);
        if imp.layers.borrow().editorconfig != layer {
            imp.layers.borrow_mut().editorconfig = layer;
            self.resolve();
        }
    }

    /// Sets the line ends and the encoding `document` is written with to
    /// those its `.editorconfig` files name, where they name them and the
    /// preferences discover settings: once its file is read, whose own the
    /// read detected, and whenever the files are read again. What a person
    /// chooses after that, in the properties or the save dialog, stands
    /// until then (`EditorConfig`'s `end_of_line` and `charset`, which
    /// upstream ignored, item 76). Without the discovery of settings the
    /// document is written as it was read, its byte order mark too.
    ///
    /// A file whose `charset` is `latin1` that GtkSourceView read as ISO
    /// 8859-15, its fallback for text of eight bits that is no UTF-8, or
    /// with a conversion's fallback, bytes it could not read as escapes, is
    /// read again as ISO 8859-1, where every byte is a character, before the
    /// person edits it: ISO 8859-15 reads eight of Latin-1's bytes as other
    /// characters (`A4` as the euro sign, `A6` `A8` `B4` `B8` `BC` `BD`
    /// `BE` as S, s, Z and z with caron, OE, oe and Y with diaeresis), which
    /// ISO 8859-1 cannot write back, and a fallback's escapes would be
    /// written as text.
    fn write_as_editorconfig_says(&self, document: &Document) {
        let imp = self.imp();
        let discover = imp
            .preferences
            .get()
            .is_some_and(|preferences| preferences.boolean(keys::DISCOVER_SETTINGS));
        if !discover {
            document.set_byte_order_mark(None);
            return;
        }
        let written_with = imp.written_with.get();
        document.set_byte_order_mark(written_with.character_set.and_then(byte_order_mark));
        if let Some(end) = written_with.end_of_line {
            document.set_newline_type(newline_type(end));
        }
        match written_with.character_set {
            Some(editorconfig::CharacterSet::Latin1) if misread_as_latin1(document) => {
                read_as_latin1(document);
            }
            Some(set) => document.set_charset(charset(set).to_owned()),
            None => {}
        }
    }
}

/// What a document's `.editorconfig` files say it is written with: its
/// line ends and its encoding, each where they name one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct WrittenWith {
    /// `end_of_line`.
    end_of_line: Option<editorconfig::EndOfLine>,
    /// `charset`.
    character_set: Option<editorconfig::CharacterSet>,
}

/// Whether a document of `EditorConfig`'s `charset` is written with a byte
/// order mark: `utf-8-bom` with one, `utf-8` and `latin1` without -- ISO
/// 8859-1 has no character for it -- and `utf-16be` and `utf-16le` as the
/// text is, a mark it was read with kept: the specification says nothing
/// of a mark there, and the editors that read it differ.
fn byte_order_mark(set: editorconfig::CharacterSet) -> Option<bool> {
    match set {
        editorconfig::CharacterSet::Utf8WithByteOrderMark => Some(true),
        editorconfig::CharacterSet::Utf8 | editorconfig::CharacterSet::Latin1 => Some(false),
        editorconfig::CharacterSet::Utf16BigEndian
        | editorconfig::CharacterSet::Utf16LittleEndian => None,
    }
}

/// GtkSourceView's line ends of `EditorConfig`'s `end_of_line`.
fn newline_type(end: editorconfig::EndOfLine) -> sourceview5::NewlineType {
    match end {
        editorconfig::EndOfLine::LineFeed => sourceview5::NewlineType::Lf,
        editorconfig::EndOfLine::CarriageReturn => sourceview5::NewlineType::Cr,
        editorconfig::EndOfLine::CarriageReturnLineFeed => sourceview5::NewlineType::CrLf,
    }
}

/// The character set, as GtkSourceView's encodings name it, of
/// `EditorConfig`'s `charset`: `latin1` is ISO 8859-1, which GtkSourceView's
/// loader, trying ISO 8859-15 first, never detects by itself.
fn charset(set: editorconfig::CharacterSet) -> &'static str {
    match set {
        editorconfig::CharacterSet::Latin1 => "ISO-8859-1",
        editorconfig::CharacterSet::Utf8 | editorconfig::CharacterSet::Utf8WithByteOrderMark => {
            "UTF-8"
        }
        editorconfig::CharacterSet::Utf16BigEndian => "UTF-16BE",
        editorconfig::CharacterSet::Utf16LittleEndian => "UTF-16LE",
    }
}

/// Whether `document`'s file was read in a way that does not keep the
/// bytes of a Latin-1 file: in a legacy set other than ISO 8859-1 -- the
/// legacy set of the person's language, Windows-1252 for most, whose
/// characters at 0x80 to 0x9F Latin-1 does not have --, or with its bytes
/// that are no UTF-8 shown as their codes. A file that is UTF-8 throughout
/// is read as UTF-8, which Latin-1's text with a letter beyond ASCII never
/// is, and one in UTF-16 or UTF-32 by the byte order mark it begins with,
/// which a Latin-1 text never does. A file read in an encoding the person
/// chose is read so: their choice stands over the file's settings.
fn misread_as_latin1(document: &Document) -> bool {
    use atomos_text_editor_model::encoding::{self, Region};

    if document.charset_chosen() {
        return false;
    }
    let charset = document.charset();
    let legacy = encoding::find(&charset).is_none_or(|found| found.region != Region::Unicode);
    (legacy && !charset.eq_ignore_ascii_case("ISO-8859-1")) || document.shows_codes()
}

/// Reads `document`'s file again as ISO 8859-1, once the read that ran
/// has ended, where it is still read so and has no changes of the person's
/// nor a draft restored, whose text is not set aside unasked; it is written
/// as ISO 8859-1 in any case.
fn read_as_latin1(document: &Document) {
    let latin1 = charset(editorconfig::CharacterSet::Latin1);
    glib::spawn_future_local(glib::clone!(
        #[weak]
        document,
        async move {
            document.until_idle().await;
            if misread_as_latin1(&document)
                && let Some(consent) = Consent::unchanged(&document)
            {
                // A failure is the document's to show (`Document::reload`).
                let _ = document.reload(consent, Some(latin1)).await;
            }
            document.set_charset(latin1.to_owned());
        }
    ));
}

/// The layer the worker reading the `.editorconfig` files answered, and
/// what they say the document is written with, matched three ways (R12.2):
/// what it read, each file it passed over said to `journal` whole
/// (R13.2); or, where the files could not be matched or the worker
/// panicked, none -- the page keeps its other settings, the document its
/// line ends and encoding -- `journal` saying why.
fn editorconfig_answered(
    answer: Result<Result<EditorconfigRead, std::io::Error>, Box<dyn std::any::Any + Send>>,
    journal: &mut dyn Journal,
) -> (Layer, WrittenWith) {
    match answer {
        Ok(Ok(read)) => {
            for unread in &read.passed_over {
                journal.say(
                    Priority::Warning,
                    &TEXT_EDITOR_EDITORCONFIG_NOT_READ,
                    atomos_desktop_kit::journal::said(unread),
                );
            }
            (read.layer, read.written_with)
        }
        Ok(Err(error)) => {
            journal.say(
                Priority::Warning,
                &TEXT_EDITOR_EDITORCONFIG_NOT_READ,
                format_args!(
                    "the .editorconfig files could not be matched: {}",
                    atomos_desktop_kit::journal::said(&error)
                ),
            );
            (Layer::default(), WrittenWith::default())
        }
        Err(_) => {
            journal.say(
                Priority::Error,
                &APP_WORK_PANICKED,
                "a reading of the .editorconfig files above a document panicked",
            );
            (Layer::default(), WrittenWith::default())
        }
    }
}

/// What the `.editorconfig` files above a document said, and the files
/// passed over with why.
#[derive(Debug, Default)]
struct EditorconfigRead {
    /// What the files read say.
    layer: Layer,
    /// What they say the document is written with.
    written_with: WrittenWith,
    /// The files that are there but could not be read or parsed, nearest
    /// first.
    passed_over: Vec<Unread>,
}

/// Why an `.editorconfig` file above a document was passed over: the file
/// said by how many folders above the document's own it stands, never by
/// its path, which is below the person's home and so their content, which
/// no journal entry holds (CONTRIBUTING §12d).
#[derive(Debug, thiserror::Error)]
enum Unread {
    /// It could not be opened, asked about or read as UTF-8.
    #[error("{} could not be read", placed(*.above))]
    Read {
        /// How many folders above the document's own it stands: none for
        /// the document's own folder.
        above: usize,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// It is no `EditorConfig` file the model takes.
    #[error("{} is no EditorConfig file this reader takes", placed(*.above))]
    Parse {
        /// How many folders above the document's own it stands: none for
        /// the document's own folder.
        above: usize,
        /// Why.
        #[source]
        source: editorconfig::Error,
    },
}

/// The `.editorconfig` file `above` folders above a document's own, as
/// [`Unread`] says it.
fn placed(above: usize) -> String {
    match above {
        0 => String::from("the .editorconfig file in the document's folder"),
        1 => String::from("the .editorconfig file one folder above the document's"),
        _ => format!("the .editorconfig file {above} folders above the document's"),
    }
}

/// Whether the setting of property `name` differs between `a` and `b`.
fn changed(a: &Settings, b: &Settings, name: &str) -> bool {
    match name {
        "custom-font" => a.custom_font != b.custom_font,
        "use-system-font" => a.use_system_font != b.use_system_font,
        "insert-spaces-instead-of-tabs" => {
            a.insert_spaces_instead_of_tabs != b.insert_spaces_instead_of_tabs
        }
        "right-margin-position" => a.right_margin_position != b.right_margin_position,
        "show-line-numbers" => a.show_line_numbers != b.show_line_numbers,
        "show-right-margin" => a.show_right_margin != b.show_right_margin,
        "wrap-text" => a.wrap_text != b.wrap_text,
        "tab-width" => a.tab_width != b.tab_width,
        "show-map" => a.show_map != b.show_map,
        "highlight-current-line" => a.highlight_current_line != b.highlight_current_line,
        "auto-indent" => a.auto_indent != b.auto_indent,
        "indent-width" => a.indent_width != b.indent_width,
        "highlight-matching-brackets" => {
            a.highlight_matching_brackets != b.highlight_matching_brackets
        }
        "implicit-trailing-newline" => a.implicit_trailing_newline != b.implicit_trailing_newline,
        _ => a.trim_trailing_whitespace != b.trim_trailing_whitespace,
    }
}

/// The preferences in `preferences` as the model's settings: each key read,
/// and a value outside its range left at the model's default (GSettings
/// holds the ranges already; the model holds them again).
#[must_use]
pub fn preferences(preferences: &gio::Settings) -> Settings {
    let fallback = Settings::default();
    Settings {
        custom_font: Font::of_preferences(
            preferences.boolean(keys::USE_SYSTEM_FONT),
            &preferences.string(keys::CUSTOM_FONT),
        ),
        insert_spaces_instead_of_tabs: enumerated::<IndentStyle>(preferences, keys::INDENT_STYLE)
            == Some(IndentStyle::Space),
        right_margin_position: MarginPosition::new(preferences.uint(keys::RIGHT_MARGIN_POSITION))
            .unwrap_or(fallback.right_margin_position),
        show_line_numbers: preferences.boolean(keys::SHOW_LINE_NUMBERS),
        show_right_margin: preferences.boolean(keys::SHOW_RIGHT_MARGIN),
        use_system_font: preferences.boolean(keys::USE_SYSTEM_FONT),
        wrap_text: preferences.boolean(keys::WRAP_TEXT),
        tab_width: Width::new(preferences.uint(keys::TAB_WIDTH)).unwrap_or(fallback.tab_width),
        show_map: preferences.boolean(keys::SHOW_MAP),
        highlight_current_line: preferences.boolean(keys::HIGHLIGHT_CURRENT_LINE),
        auto_indent: preferences.boolean(keys::AUTO_INDENT),
        indent_width: IndentWidth::new(preferences.int(keys::INDENT_WIDTH))
            .unwrap_or(fallback.indent_width),
        highlight_matching_brackets: preferences.boolean(keys::HIGHLIGHT_MATCHING_BRACKETS),
        implicit_trailing_newline: fallback.implicit_trailing_newline,
        trim_trailing_whitespace: preferences.boolean(keys::TRIM_TRAILING_WHITESPACE),
    }
}

/// What the `.editorconfig` files above `document` say, read from disk:
/// nearest first up to the first that is the root, each at most the
/// model's bound. A file that is not there, or is no regular file, is
/// passed over; one that cannot be read or parsed is passed over and
/// placed -- by how many folders above the document's own it stands --,
/// with why, in what is read.
///
/// # Errors
///
/// Where the document's path cannot be matched against its files at all
/// (not absolute, or longer than the model takes).
fn editorconfig_read(document: &std::path::Path) -> Result<EditorconfigRead, std::io::Error> {
    let candidates = editorconfig::candidates(document).map_err(std::io::Error::other)?;
    let mut files: Vec<(PathBuf, editorconfig::File)> = Vec::new();
    let mut passed_over = Vec::new();
    for (above, candidate) in candidates.into_iter().enumerate() {
        // An `.editorconfig` file is UTF-8 (the specification, "File
        // Format"): other bytes are an error of reading it.
        let text = match crate::worker::regular_file(
            &candidate,
            editorconfig::MAXIMUM_FILE_LENGTH,
            crate::worker::Link::Followed,
        )
        .and_then(|bytes| {
            bytes
                .map(String::from_utf8)
                .transpose()
                .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
        }) {
            Ok(Some(text)) => text,
            Ok(None) => continue,
            Err(source) => {
                passed_over.push(Unread::Read { above, source });
                continue;
            }
        };
        let parsed = match editorconfig::read(&text) {
            Ok(parsed) => parsed,
            Err(source) => {
                passed_over.push(Unread::Parse { above, source });
                continue;
            }
        };
        let root = parsed.is_root();
        files.push((candidate, parsed));
        if root {
            break;
        }
    }
    let files: Vec<(&std::path::Path, &editorconfig::File)> = files
        .iter()
        .map(|(path, file)| (path.as_path(), file))
        .collect();
    let properties =
        editorconfig::properties(document, &files, &std::sync::atomic::AtomicBool::new(false))
            .map_err(std::io::Error::other)?;
    Ok(EditorconfigRead {
        layer: properties.layer(),
        written_with: WrittenWith {
            end_of_line: properties.end_of_line(),
            character_set: properties.character_set(),
        },
        passed_over,
    })
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;

    use atomos_journal::message::desktop::APP_WORK_PANICKED;
    use atomos_journal::message::text_editor::TEXT_EDITOR_EDITORCONFIG_NOT_READ;
    use atomos_journal::{Priority, Recording};
    use atomos_text_editor_model::editorconfig;
    use atomos_text_editor_model::settings::{IndentWidth, Layer, Width};

    use super::{
        EditorconfigRead, Unread, WrittenWith, byte_order_mark, charset, editorconfig_answered,
        editorconfig_read, newline_type,
    };

    /// Why a file was passed over, as the test compares it.
    #[derive(Debug, PartialEq)]
    enum Why {
        /// The system's error number, where it gave one, and its kind.
        Io(Option<i32>, std::io::ErrorKind),
        /// The model's refusal.
        Parse(editorconfig::Error),
    }

    /// Writes `text` to `path`, in a directory there already.
    fn written(path: &Path, text: &[u8]) {
        std::fs::write(path, text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }

    /// What the worker read is the layer, the files it passed over said to
    /// the journal; files that could not be matched, and a worker that
    /// panicked, answer none, said to the journal, rather than collapsing
    /// unnoticed (R12.2).
    #[test]
    fn a_worker_s_layer_is_taken_and_its_failures_answer_none() {
        let layer = Layer {
            wrap_text: Some(true),
            ..Layer::default()
        };
        let written_with = WrittenWith {
            end_of_line: Some(editorconfig::EndOfLine::CarriageReturnLineFeed),
            character_set: Some(editorconfig::CharacterSet::Latin1),
        };
        let read = EditorconfigRead {
            layer: layer.clone(),
            written_with,
            passed_over: vec![Unread::Read {
                above: 0,
                source: std::io::Error::from(std::io::ErrorKind::PermissionDenied),
            }],
        };
        let mut journal = Recording::default();
        assert_eq!(
            editorconfig_answered(Ok(Ok(read)), &mut journal),
            (layer, written_with)
        );
        let unmatched = editorconfig_read(Path::new("relative/notes.txt"));
        assert!(unmatched.is_err(), "a relative path was matched");
        assert_eq!(
            editorconfig_answered(Ok(unmatched), &mut journal),
            (Layer::default(), WrittenWith::default())
        );
        assert_eq!(
            editorconfig_answered(Err(Box::new("the worker panicked")), &mut journal),
            (Layer::default(), WrittenWith::default())
        );
        assert_eq!(
            journal.said(),
            [
                TEXT_EDITOR_EDITORCONFIG_NOT_READ.name,
                TEXT_EDITOR_EDITORCONFIG_NOT_READ.name,
                APP_WORK_PANICKED.name,
            ]
        );
        // The file passed over is said by where it lies from the document,
        // never by its path (REQ-SEC-250).
        assert!(
            journal.entries[0]
                .text
                .starts_with("the .editorconfig file in the document's folder could not be read: "),
            "{}",
            journal.entries[0].text
        );
        assert_eq!(journal.entries[2].priority, Priority::Error);
    }

    /// Requirement: M12.22, `EditorConfig` in full: every `end_of_line` and
    /// `charset` the specification names is written as it says, a byte
    /// order mark with `utf-8-bom` alone. Technique: equivalence
    /// partitioning over the specification's values, one row each. Oracle:
    /// GtkSourceView's own line ends, the names its table of encodings
    /// gives (`gtksourceencoding.c`), which the window test of the bytes
    /// written holds the program to, and the module's rule of the mark.
    #[test]
    fn every_line_end_and_character_set_of_editorconfig_is_one_gtksourceview_writes() {
        assert_eq!(
            [
                editorconfig::EndOfLine::LineFeed,
                editorconfig::EndOfLine::CarriageReturn,
                editorconfig::EndOfLine::CarriageReturnLineFeed,
            ]
            .map(newline_type),
            [
                sourceview5::NewlineType::Lf,
                sourceview5::NewlineType::Cr,
                sourceview5::NewlineType::CrLf,
            ]
        );
        for (set, name, marked) in [
            (
                editorconfig::CharacterSet::Latin1,
                "ISO-8859-1",
                Some(false),
            ),
            (editorconfig::CharacterSet::Utf8, "UTF-8", Some(false)),
            (
                editorconfig::CharacterSet::Utf8WithByteOrderMark,
                "UTF-8",
                Some(true),
            ),
            (editorconfig::CharacterSet::Utf16BigEndian, "UTF-16BE", None),
            (
                editorconfig::CharacterSet::Utf16LittleEndian,
                "UTF-16LE",
                None,
            ),
        ] {
            assert_eq!(charset(set), name);
            assert_eq!(byte_order_mark(set), marked, "{set:?}");
        }
    }

    /// Each `.editorconfig` file that is there but cannot be opened, read as
    /// UTF-8 or parsed is passed over and placed with why, nearest first;
    /// one that is not there, or is a FIFO, is passed over unsaid; the
    /// others are read up to the root. Verifies: REQ-SEC-250. Technique:
    /// partition -- a file there and unread, absent, a FIFO. Oracle:
    /// specification (CONTRIBUTING §12d: placed by its distance, never its
    /// path).
    #[test]
    fn each_editorconfig_file_passed_over_is_placed_with_why() {
        let scratch =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let root = scratch.path();
        let deepest = root.join("a/b/c/d/e");
        std::fs::create_dir_all(&deepest)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        written(
            &root.join(".editorconfig"),
            b"root = true\n[*]\nindent_size = 5\n",
        );
        let denied = root.join("a/.editorconfig");
        written(&denied, b"[*]\ntab_width = 3\n");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the file this test wrote, closed to provoke"
        )]
        std::fs::set_permissions(&denied, std::fs::Permissions::from_mode(0o000))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        // A process that may read any file -- root's, or one holding
        // CAP_DAC_OVERRIDE -- reads the denied one too: no refusal then.
        let refused = std::fs::File::open(&denied).is_err();
        written(&root.join("a/b/.editorconfig"), b"[*]\n# \xff\n");
        written(&root.join("a/b/c/.editorconfig"), b"no pair here\n");
        let looped = root.join("a/b/c/d/.editorconfig");
        std::os::unix::fs::symlink(&looped, &looped)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        atomos_syscall::fs::mknodat(
            atomos_syscall::fs::CWD,
            deepest.join(".editorconfig"),
            atomos_syscall::fs::FileType::Fifo,
            atomos_syscall::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let read = editorconfig_read(&deepest.join("notes.txt"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the file this test wrote, opened again"
        )]
        std::fs::set_permissions(&denied, std::fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(read.layer.indent_width, IndentWidth::new(5));
        // The root's indent size is its tab width too; the denied file's
        // 3 is not read where it is refused.
        assert_eq!(
            read.layer.tab_width,
            Width::new(if refused { 5 } else { 3 }),
            "a file passed over was read"
        );
        let errno = |errno: atomos_syscall_process::Errno| {
            let error = std::io::Error::from(errno);
            Why::Io(error.raw_os_error(), error.kind())
        };
        let placed: Vec<(usize, Why)> = read
            .passed_over
            .iter()
            .map(|unread| match unread {
                Unread::Read { above, source } => {
                    (*above, Why::Io(source.raw_os_error(), source.kind()))
                }
                Unread::Parse { above, source } => (*above, Why::Parse(source.clone())),
            })
            .collect();
        // The document is in `a/b/c/d/e`: the loop in `d` is one folder
        // above its own, the malformed file in `c` two, the one not UTF-8
        // in `b` three, the denied one in `a` four.
        let denied_above = 4;
        let expected: Vec<(usize, Why)> = [
            (1, errno(atomos_syscall_process::Errno::LOOP)),
            (2, Why::Parse(editorconfig::Error::Malformed { line: 1 })),
            (3, Why::Io(None, std::io::ErrorKind::InvalidData)),
            (denied_above, errno(atomos_syscall_process::Errno::ACCESS)),
        ]
        .into_iter()
        .filter(|(above, _)| refused || *above != denied_above)
        .collect();
        assert_eq!(placed, expected);
        let nearest = read
            .passed_over
            .first()
            .map_or_else(String::new, |unread| atomos_error::said(unread));
        assert!(
            nearest.starts_with(
                "the .editorconfig file one folder above the document's could not be read: "
            ),
            "{nearest}"
        );
    }

    /// Verifies: REQ-SEC-250. Technique: partition -- an `.editorconfig`
    /// file unread and one unparsed, in the document's own folder, one
    /// folder above it and several. Oracle: the journal's content rule
    /// (CONTRIBUTING §12d): each is placed by how many folders above the
    /// document's own it stands, never by its path below the person's home.
    #[test]
    fn an_editorconfig_file_passed_over_is_placed_and_never_named_by_its_path() {
        let denied = || std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        assert_eq!(
            Unread::Read {
                above: 0,
                source: denied(),
            }
            .to_string(),
            "the .editorconfig file in the document's folder could not be read"
        );
        assert_eq!(
            Unread::Read {
                above: 1,
                source: denied(),
            }
            .to_string(),
            "the .editorconfig file one folder above the document's could not be read"
        );
        assert_eq!(
            Unread::Parse {
                above: 3,
                source: editorconfig::Error::Malformed { line: 1 },
            }
            .to_string(),
            "the .editorconfig file 3 folders above the document's is no EditorConfig file \
             this reader takes"
        );
    }
}
