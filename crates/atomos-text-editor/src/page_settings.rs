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

use atomos_text_editor_model::modeline::{self, Modeline};
use atomos_text_editor_model::settings::{
    self, Font, IndentWidth, Layer, Layers, MarginPosition, Resolution, Settings, Source,
    StyleVariant, Width,
};
use atomos_text_editor_model::{defaults, editorconfig};
use glib::subclass::prelude::*;
use gtk::prelude::*;
use sourceview5::prelude::*;

use crate::document::Document;
use crate::settings::{IndentStyle, enumerated, keys};
use crate::style;

/// How long the text rests before its modelines are read again.
pub const MODELINE_PAUSE: Duration = Duration::from_millis(250);

/// The properties, by name, each a setting of the model's [`Settings`].
const PROPERTIES: [&str; 17] = [
    "custom-font",
    "use-system-font",
    "style-scheme",
    "style-variant",
    "insert-spaces-instead-of-tabs",
    "right-margin-position",
    "show-line-numbers",
    "show-right-margin",
    "wrap-text",
    "tab-width",
    "show-map",
    "show-grid",
    "highlight-current-line",
    "auto-indent",
    "indent-width",
    "highlight-matching-brackets",
    "implicit-trailing-newline",
];

mod imp {
    use super::{
        Cell, Document, Font, IndentWidth, Layers, LazyLock, MarginPosition, OnceCell, RefCell,
        Resolution, StyleVariant, Width,
    };
    use glib::prelude::*;
    use glib::subclass::prelude::*;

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
                    glib::ParamSpecString::builder("style-scheme")
                        .explicit_notify()
                        .build(),
                    glib::ParamSpecString::builder("style-variant")
                        .explicit_notify()
                        .build(),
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
                    boolean("show-grid"),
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
                "style-scheme" => settings.style_scheme.to_value(),
                "style-variant" => settings.style_variant.word().to_value(),
                "insert-spaces-instead-of-tabs" => {
                    settings.insert_spaces_instead_of_tabs.to_value()
                }
                "right-margin-position" => settings.right_margin_position.get().to_value(),
                "show-line-numbers" => settings.show_line_numbers.to_value(),
                "show-right-margin" => settings.show_right_margin.to_value(),
                "wrap-text" => settings.wrap_text.to_value(),
                "tab-width" => settings.tab_width.get().to_value(),
                "show-map" => settings.show_map.to_value(),
                "show-grid" => settings.show_grid.to_value(),
                "highlight-current-line" => settings.highlight_current_line.to_value(),
                "auto-indent" => settings.auto_indent.to_value(),
                "indent-width" => settings.indent_width.get().to_value(),
                "highlight-matching-brackets" => settings.highlight_matching_brackets.to_value(),
                "implicit-trailing-newline" => settings.implicit_trailing_newline.to_value(),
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
                "style-scheme" => page.style_scheme = value.get::<Option<String>>().ok().flatten(),
                "style-variant" => {
                    page.style_variant = value
                        .get::<Option<String>>()
                        .ok()
                        .flatten()
                        .and_then(|word| word.parse::<StyleVariant>().ok());
                }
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
                "show-grid" => page.show_grid = boolean(),
                "highlight-current-line" => page.highlight_current_line = boolean(),
                "auto-indent" => page.auto_indent = boolean(),
                "indent-width" => {
                    page.indent_width = value.get::<i32>().ok().and_then(IndentWidth::new);
                }
                "highlight-matching-brackets" => page.highlight_matching_brackets = boolean(),
                // The last writable property: `implicit-trailing-newline`
                // (`font` is read-only, and GObject writes no other).
                _ => page.implicit_trailing_newline = boolean(),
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
            "style-scheme" => sources.style_scheme,
            "style-variant" => sources.style_variant,
            "insert-spaces-instead-of-tabs" => sources.insert_spaces_instead_of_tabs,
            "right-margin-position" => sources.right_margin_position,
            "show-line-numbers" => sources.show_line_numbers,
            "show-right-margin" => sources.show_right_margin,
            "wrap-text" => sources.wrap_text,
            "tab-width" => sources.tab_width,
            "show-map" => sources.show_map,
            "show-grid" => sources.show_grid,
            "highlight-current-line" => sources.highlight_current_line,
            "auto-indent" => sources.auto_indent,
            "indent-width" => sources.indent_width,
            "highlight-matching-brackets" => sources.highlight_matching_brackets,
            "implicit-trailing-newline" => sources.implicit_trailing_newline,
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
        let path = imp
            .document
            .upgrade()
            .and_then(|document| document.file())
            .and_then(|file| file.path());
        let Some(path) = path else {
            imp.layers.borrow_mut().editorconfig = Layer::default();
            self.resolve();
            return;
        };
        let weak = self.downgrade();
        glib::spawn_future_local(async move {
            let answer = gio::spawn_blocking(move || editorconfig_read(&path)).await;
            let layer = editorconfig_answered(answer);
            let Some(page_settings) = weak.upgrade() else {
                return;
            };
            let imp = page_settings.imp();
            if imp.editorconfig_reads.get() == read && imp.layers.borrow().editorconfig != layer {
                imp.layers.borrow_mut().editorconfig = layer;
                page_settings.resolve();
            }
        });
    }
}

/// The layer the worker reading the `.editorconfig` files answered, matched
/// three ways (R12.2): what it read, each file it passed over said to the
/// journal whole (R13.2); or, where the files could not be matched or the
/// worker panicked, none -- the page keeps its other settings -- the
/// journal saying why.
fn editorconfig_answered(answer: std::thread::Result<std::io::Result<EditorconfigRead>>) -> Layer {
    match crate::worker::joined(answer) {
        Ok(read) => {
            for unread in &read.passed_over {
                atomos_desktop_kit::journal::failed(
                    atomos_journal::Priority::Warning,
                    "reading an .editorconfig file",
                    unread,
                );
            }
            read.layer
        }
        Err(error) => {
            atomos_desktop_kit::journal::failed(
                atomos_journal::Priority::Warning,
                "reading the .editorconfig files",
                &error,
            );
            Layer::default()
        }
    }
}

/// What the `.editorconfig` files above a document said, and the files
/// passed over with why.
#[derive(Debug, Default)]
struct EditorconfigRead {
    /// What the files read say.
    layer: Layer,
    /// The files that are there but could not be read or parsed, nearest
    /// first.
    passed_over: Vec<Unread>,
}

/// Why an `.editorconfig` file above a document was passed over.
#[derive(Debug, thiserror::Error)]
enum Unread {
    /// It could not be opened, asked about or read as UTF-8.
    #[error("{} could not be read", path.display())]
    Read {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// It is no `EditorConfig` file the model takes.
    #[error("{} is no EditorConfig file this reader takes", path.display())]
    Parse {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: editorconfig::Error,
    },
}

/// Whether the setting of property `name` differs between `a` and `b`.
fn changed(a: &Settings, b: &Settings, name: &str) -> bool {
    match name {
        "custom-font" => a.custom_font != b.custom_font,
        "use-system-font" => a.use_system_font != b.use_system_font,
        "style-scheme" => a.style_scheme != b.style_scheme,
        "style-variant" => a.style_variant != b.style_variant,
        "insert-spaces-instead-of-tabs" => {
            a.insert_spaces_instead_of_tabs != b.insert_spaces_instead_of_tabs
        }
        "right-margin-position" => a.right_margin_position != b.right_margin_position,
        "show-line-numbers" => a.show_line_numbers != b.show_line_numbers,
        "show-right-margin" => a.show_right_margin != b.show_right_margin,
        "wrap-text" => a.wrap_text != b.wrap_text,
        "tab-width" => a.tab_width != b.tab_width,
        "show-map" => a.show_map != b.show_map,
        "show-grid" => a.show_grid != b.show_grid,
        "highlight-current-line" => a.highlight_current_line != b.highlight_current_line,
        "auto-indent" => a.auto_indent != b.auto_indent,
        "indent-width" => a.indent_width != b.indent_width,
        "highlight-matching-brackets" => {
            a.highlight_matching_brackets != b.highlight_matching_brackets
        }
        _ => a.implicit_trailing_newline != b.implicit_trailing_newline,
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
        style_scheme: preferences.string(keys::STYLE_SCHEME).to_string(),
        style_variant: preferences
            .string(keys::STYLE_VARIANT)
            .parse()
            .unwrap_or(fallback.style_variant),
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
        show_grid: preferences.boolean(keys::SHOW_GRID),
        highlight_current_line: preferences.boolean(keys::HIGHLIGHT_CURRENT_LINE),
        auto_indent: preferences.boolean(keys::AUTO_INDENT),
        indent_width: IndentWidth::new(preferences.int(keys::INDENT_WIDTH))
            .unwrap_or(fallback.indent_width),
        highlight_matching_brackets: preferences.boolean(keys::HIGHLIGHT_MATCHING_BRACKETS),
        implicit_trailing_newline: fallback.implicit_trailing_newline,
    }
}

/// The text of the `.editorconfig` file at `path`, at most one byte past
/// the model's bound: none where there is no such file, or it is no regular
/// file -- opening a FIFO would wait for a writer, holding the worker for
/// good. A link is followed to what it names. The file is opened without
/// waiting and without becoming a controlling terminal, and its type read
/// of what was opened, so that a FIFO put in its place after a look at its
/// name holds nothing either.
///
/// # Errors
///
/// Where the file is there but cannot be opened, asked about, or read as
/// UTF-8.
fn editorconfig_text(path: &std::path::Path) -> std::io::Result<Option<String>> {
    use rustix::fs::{Mode, OFlags};
    use std::io::Read as _;
    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    let file = match rustix::fs::open(path, flags, Mode::empty()) {
        Ok(opened) => std::fs::File::from(opened),
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(errno) => return Err(errno.into()),
    };
    if !file.metadata()?.is_file() {
        return Ok(None);
    }
    let mut text = String::new();
    let limit = u64::try_from(editorconfig::MAXIMUM_FILE_LENGTH).unwrap_or(u64::MAX) + 1;
    file.take(limit).read_to_string(&mut text)?;
    Ok(Some(text))
}

/// What the `.editorconfig` files above `document` say, read from disk:
/// nearest first up to the first that is the root, each at most the
/// model's bound. A file that is not there, or is no regular file, is
/// passed over; one that cannot be read or parsed is passed over and
/// named, with why, in what is read.
///
/// # Errors
///
/// Where the document's path cannot be matched against its files at all
/// (not absolute, or longer than the model takes).
fn editorconfig_read(document: &std::path::Path) -> std::io::Result<EditorconfigRead> {
    let candidates = editorconfig::candidates(document).map_err(std::io::Error::other)?;
    let mut files: Vec<(PathBuf, editorconfig::File)> = Vec::new();
    let mut passed_over = Vec::new();
    for candidate in candidates {
        let text = match editorconfig_text(&candidate) {
            Ok(Some(text)) => text,
            Ok(None) => continue,
            Err(source) => {
                passed_over.push(Unread::Read {
                    path: candidate,
                    source,
                });
                continue;
            }
        };
        let parsed = match editorconfig::read(&text) {
            Ok(parsed) => parsed,
            Err(source) => {
                passed_over.push(Unread::Parse {
                    path: candidate,
                    source,
                });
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
        passed_over,
    })
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;

    use atomos_text_editor_model::editorconfig;
    use atomos_text_editor_model::settings::{IndentWidth, Layer, Width};

    use super::{EditorconfigRead, Unread, editorconfig_answered, editorconfig_read};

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
        std::fs::write(path, text)
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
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
        let read = EditorconfigRead {
            layer: layer.clone(),
            passed_over: vec![Unread::Read {
                path: "/nowhere/.editorconfig".into(),
                source: std::io::Error::from(std::io::ErrorKind::PermissionDenied),
            }],
        };
        assert_eq!(editorconfig_answered(Ok(Ok(read))), layer);
        let unmatched = editorconfig_read(Path::new("relative/notes.txt"));
        assert!(unmatched.is_err(), "a relative path was matched");
        assert_eq!(editorconfig_answered(Ok(unmatched)), Layer::default());
        assert_eq!(
            editorconfig_answered(Err(Box::new("the worker panicked"))),
            Layer::default()
        );
    }

    /// Each `.editorconfig` file that is there but cannot be opened, read as
    /// UTF-8 or parsed is passed over and named with why, nearest first; one
    /// that is not there, or is a FIFO, is passed over unnamed; the others
    /// are read up to the root.
    #[test]
    fn each_editorconfig_file_passed_over_is_named_with_why() {
        let scratch =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        let root = scratch.path();
        let deepest = root.join("a/b/c/d/e");
        std::fs::create_dir_all(&deepest)
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        written(
            &root.join(".editorconfig"),
            b"root = true\n[*]\nindent_size = 5\n",
        );
        let denied = root.join("a/.editorconfig");
        written(&denied, b"[*]\ntab_width = 3\n");
        std::fs::set_permissions(&denied, std::fs::Permissions::from_mode(0o000))
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        // A process that may read any file -- root's, or one holding
        // CAP_DAC_OVERRIDE -- reads the denied one too: no refusal then.
        let refused = std::fs::File::open(&denied).is_err();
        written(&root.join("a/b/.editorconfig"), b"[*]\n# \xff\n");
        written(&root.join("a/b/c/.editorconfig"), b"no pair here\n");
        let looped = root.join("a/b/c/d/.editorconfig");
        std::os::unix::fs::symlink(&looped, &looped)
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        let fifo = std::process::Command::new("mkfifo")
            .arg(deepest.join(".editorconfig"))
            .status()
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        assert!(fifo.success(), "mkfifo: {fifo}");
        let read = editorconfig_read(&deepest.join("notes.txt"))
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        std::fs::set_permissions(&denied, std::fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        assert_eq!(read.layer.indent_width, IndentWidth::new(5));
        // The root's indent size is its tab width too; the denied file's
        // 3 is not read where it is refused.
        assert_eq!(
            read.layer.tab_width,
            Width::new(if refused { 5 } else { 3 }),
            "a file passed over was read"
        );
        let errno = |errno: rustix::io::Errno| {
            let error = std::io::Error::from(errno);
            Why::Io(error.raw_os_error(), error.kind())
        };
        let named: Vec<(&Path, Why)> = read
            .passed_over
            .iter()
            .map(|unread| match unread {
                Unread::Read { path, source } => (
                    path.as_path(),
                    Why::Io(source.raw_os_error(), source.kind()),
                ),
                Unread::Parse { path, source } => (path.as_path(), Why::Parse(source.clone())),
            })
            .collect();
        let malformed = root.join("a/b/c/.editorconfig");
        let not_utf8 = root.join("a/b/.editorconfig");
        let expected: Vec<(&Path, Why)> = [
            (looped.as_path(), errno(rustix::io::Errno::LOOP)),
            (
                malformed.as_path(),
                Why::Parse(editorconfig::Error::Malformed { line: 1 }),
            ),
            (
                not_utf8.as_path(),
                Why::Io(None, std::io::ErrorKind::InvalidData),
            ),
            (denied.as_path(), errno(rustix::io::Errno::ACCESS)),
        ]
        .into_iter()
        .filter(|(path, _)| refused || *path != denied.as_path())
        .collect();
        assert_eq!(named, expected);
        let nearest = read
            .passed_over
            .first()
            .map_or_else(String::new, |unread| atomos_journal::said(unread));
        assert!(
            nearest.starts_with(&format!("{} could not be read: ", looped.display())),
            "{nearest}"
        );
    }
}
