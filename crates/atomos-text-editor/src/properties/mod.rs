// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-properties.c`, `src/editor-properties-panel.c`,
//! `src/editor-indent-model.c`, `src/editor-newline-model.c`; ported to Rust, the indentation
//! written to the page's settings and one adjustment for each width.
//!
//! The properties of the visible page, as the properties panel shows and
//! edits them: the document's file name and folder, its language, encoding
//! and line ends, the page's indentation, and the document's counts
//! (GNOME Text Editor's `EditorProperties`, `src/editor-properties.c`,
//! and its panel, `src/editor-properties-panel.c`).
//!
//! The indentation is written to the page's settings, the person's choice
//! for that page, which no modeline, `.editorconfig` file or preference
//! overrides; upstream wrote it to the view, where the next change of any
//! layer below overwrote it. Upstream also made a new adjustment and a new
//! two-way binding for the tab width each time the property was read, every
//! one of which stayed bound to the view; here each width has one
//! adjustment, bound to the page shown.
//!
//! The encoding chosen here is the one the document is next saved in; the
//! text is not read again (upstream's behaviour, kept: the encoding dialog
//! reads the file anew).

mod imp;
mod panel;
mod statistics;

use atomos_gettext::Message;
use gtk::prelude::*;
use gtk::subclass::prelude::*;

use crate::messages::{self, translated};
use crate::page::Page;
use crate::page_settings::PageSettings;

pub use panel::{OPEN_FOLDER_FAILED, Panel};
pub use statistics::{DELAY, Statistics, counted};

/// What the name of a document without a file reads.
pub const NO_NAME: &str = "\u{2014}";

/// The line ends, in the order the panel lists them.
pub const NEWLINES: [sourceview5::NewlineType; 3] = [
    sourceview5::NewlineType::Lf,
    sourceview5::NewlineType::CrLf,
    sourceview5::NewlineType::Cr,
];

/// The names of [`NEWLINES`].
pub const NEWLINE_NAMES: [Message; 3] = [
    messages::LINE_FEED,
    messages::CARRIAGE_RETURN_LINE_FEED,
    messages::CARRIAGE_RETURN,
];

/// The names of the characters a level of indentation is made of: spaces,
/// then tabs.
pub const INDENT_NAMES: [Message; 2] = [messages::SPACE, messages::TAB];

/// The fewest columns a tab or an indentation spans.
const FEWEST_COLUMNS: f64 = 1.0;

/// The most columns a tab or an indentation spans.
const MOST_COLUMNS: f64 = 32.0;

/// A failure of the panel's command.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The document has no file, so no folder to open.
    #[error("the document has no file")]
    NoFile,
    /// The app that opens folders could not open the file's folder.
    #[error("the folder could not be opened")]
    Open(#[source] atomos_desktop_kit::file_manager::Error),
}

/// A property a document or the page's settings tell, and the property of
/// the properties that follows it.
type Notifier = (&'static str, fn(&Properties));

glib::wrapper! {
    /// The properties of the visible page.
    pub struct Properties(ObjectSubclass<imp::Properties>);
}

impl Default for Properties {
    fn default() -> Self {
        Self::new()
    }
}

impl Properties {
    /// The properties of no page.
    #[must_use]
    pub fn new() -> Self {
        glib::Object::new()
    }

    /// Shows the document's file in its folder, in Files -- the app that
    /// opens folders --, by the kit's one way
    /// (`atomos_desktop_kit::file_manager`): the folder opened, the file not
    /// yet marked in it (Files's port, roadmap M22.23).
    ///
    /// # Errors
    ///
    /// [`Error::NoFile`] for a draft, [`Error::Open`] where no app opened
    /// the folder.
    pub async fn open_folder(&self, parent: Option<&gtk::Window>) -> Result<(), Error> {
        let file = self
            .page()
            .and_then(|page| page.document().file())
            .ok_or(Error::NoFile)?;
        atomos_desktop_kit::file_manager::show_item(parent, &file)
            .await
            .map_err(Error::Open)
    }

    /// Follows the page now shown: hears its document and settings, binds
    /// the widths to it, counts its document, and tells every property.
    fn page_changed(&self) {
        let imp = self.imp();
        for (object, handler) in imp.handlers.take() {
            object.disconnect(handler);
        }
        if let Some(binding) = imp.tab_width_binding.take() {
            binding.unbind();
        }
        let page = self.page();
        imp.statistics
            .set_document(page.as_ref().map(Page::document).as_ref());
        if let Some(page) = &page {
            self.follow(page);
        }
        self.notify_page();
        self.notify_name();
        self.notify_directory();
        self.notify_can_open();
        self.notify_language_name();
        self.notify_encoding_index();
        self.notify_newline_index();
        self.notify_indent_style_index();
        self.notify_auto_indent();
    }

    /// Hears `page`'s document and settings, and binds the tab width.
    fn follow(&self, page: &Page) {
        let imp = self.imp();
        let document = page.document();
        let settings = page.page_settings();
        let mut handlers: Vec<(glib::Object, glib::SignalHandlerId)> = Vec::new();
        let told: [Notifier; 6] = [
            ("language", Self::notify_language_name),
            ("charset", Self::notify_encoding_index),
            ("newline-type", Self::notify_newline_index),
            ("file", Self::notify_name),
            ("file", Self::notify_directory),
            ("file", Self::notify_can_open),
        ];
        for (property, notify) in told {
            let handler = document.connect_notify_local(
                Some(property),
                glib::clone!(
                    #[weak(rename_to = properties)]
                    self,
                    move |_, _| notify(&properties)
                ),
            );
            handlers.push((document.clone().upcast(), handler));
        }
        let told: [Notifier; 2] = [
            ("auto-indent", Self::notify_auto_indent),
            (
                "insert-spaces-instead-of-tabs",
                Self::notify_indent_style_index,
            ),
        ];
        for (property, notify) in told {
            let handler = settings.connect_notify_local(
                Some(property),
                glib::clone!(
                    #[weak(rename_to = properties)]
                    self,
                    move |_, _| notify(&properties)
                ),
            );
            handlers.push((settings.clone().upcast(), handler));
        }
        for property in ["indent-width", "tab-width"] {
            let handler = settings.connect_notify_local(
                Some(property),
                glib::clone!(
                    #[weak(rename_to = properties)]
                    self,
                    move |settings, _| properties.show_indent_width(settings)
                ),
            );
            handlers.push((settings.clone().upcast(), handler));
        }
        imp.handlers.replace(handlers);
        let binding = settings
            .bind_property("tab-width", &imp.tab_width, "value")
            .transform_to(|_, width: u32| Some(f64::from(width)))
            .transform_from(|_, value: f64| Some(columns(value)))
            .bidirectional()
            .sync_create()
            .build();
        imp.tab_width_binding.replace(Some(binding));
        self.show_indent_width(&settings);
    }

    /// Writes the indent width the spin row was set to into the page's
    /// settings: as "the tab width" where it equals the tab width, as
    /// upstream does.
    fn follow_indent_width(&self) {
        self.imp().indent_width.connect_value_changed(glib::clone!(
            #[weak(rename_to = properties)]
            self,
            move |_| properties.write_indent_width()
        ));
    }

    /// Writes the spin row's indent width into the page's settings.
    //
    // A mirror, not a binding: what is written depends on the tab width as
    // well (the tab width is written as -1), which a binding's transform of
    // one property cannot read.
    fn write_indent_width(&self) {
        let imp = self.imp();
        if imp.writing_indent.get() {
            return;
        }
        let Some(settings) = self.page().map(|page| page.page_settings()) else {
            return;
        };
        let resolved = settings.settings();
        let width = indent_width(columns(imp.indent_width.value()), resolved.tab_width.get());
        if resolved.indent_width.get() != width {
            imp.writing_indent.set(true);
            settings.set_property("indent-width", width);
            imp.writing_indent.set(false);
        }
    }

    /// Shows the indent width of `settings`, the page's, in the spin row:
    /// the tab width where the indentation is the tab width.
    //
    // A mirror, not a binding: the value shown depends on two properties of
    // the settings, the indent width and the tab width.
    fn show_indent_width(&self, settings: &PageSettings) {
        let imp = self.imp();
        if imp.writing_indent.get() {
            return;
        }
        let resolved = settings.settings();
        let shown = shown_indent_width(resolved.indent_width.get(), resolved.tab_width.get());
        imp.writing_indent.set(true);
        imp.indent_width.set_value(f64::from(shown));
        imp.writing_indent.set(false);
    }
}

/// The encodings a document can be saved in, by their names in the user's
/// language, as character set and name: GtkSourceView's, as upstream lists
/// them.
#[must_use]
pub fn encodings() -> Vec<(String, String)> {
    let mut all = sourceview5::Encoding::all();
    all.sort_by_key(|encoding| encoding.name().to_string());
    all.iter()
        .map(|encoding| {
            (
                encoding.charset().to_string(),
                encoding.to_str().to_string(),
            )
        })
        .collect()
}

/// A list of `messages` in the user's language.
fn translated_list(messages: &[Message]) -> gtk::StringList {
    let names: Vec<String> = messages
        .iter()
        .map(|message| translated(*message))
        .collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    gtk::StringList::new(&names)
}

/// The adjustment of a spin row of columns, from one to 32.
fn columns_adjustment() -> gtk::Adjustment {
    gtk::Adjustment::new(8.0, FEWEST_COLUMNS, MOST_COLUMNS, 1.0, 4.0, 0.0)
}

/// The columns a spin row's `value` stands for, from one to 32.
#[must_use]
pub fn columns(value: f64) -> u32 {
    let value = value.round().clamp(FEWEST_COLUMNS, MOST_COLUMNS);
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a whole number from one to 32"
    )]
    let columns = value as u32;
    columns
}

/// The indent width written for `columns` beside a tab width of
/// `tab_width`: -1, "the tab width", where they are equal.
#[must_use]
pub fn indent_width(columns: u32, tab_width: u32) -> i32 {
    if columns == tab_width {
        -1
    } else {
        i32::try_from(columns).unwrap_or(-1)
    }
}

/// The columns shown for an indent width of `width` beside a tab width of
/// `tab_width`: the tab width where the width is not positive.
#[must_use]
pub fn shown_indent_width(width: i32, tab_width: u32) -> u32 {
    u32::try_from(width)
        .ok()
        .filter(|width| *width > 0)
        .unwrap_or(tab_width)
}

/// The folder `file` is shown in: its path where it is local, its address
/// where it is not, "Draft" for no file (upstream's
/// `editor_properties_dup_directory`).
#[must_use]
pub fn directory_of(file: Option<&gio::File>) -> String {
    let Some(parent) = file.and_then(gio::prelude::FileExt::parent) else {
        return translated(messages::DRAFT);
    };
    if parent.is_native()
        && let Some(path) = parent.path()
    {
        return glib::filename_display_name(path).to_string();
    }
    let uri = parent.uri();
    glib::Uri::unescape_string(&uri, None).map_or_else(|| uri.to_string(), |uri| uri.to_string())
}

/// The messages the panel adds to upstream's.
#[must_use]
pub(crate) fn messages() -> Vec<Message> {
    vec![OPEN_FOLDER_FAILED]
}

#[cfg(test)]
mod tests {
    use super::{
        INDENT_NAMES, NEWLINE_NAMES, NEWLINES, columns, indent_width, messages, shown_indent_width,
    };

    #[test]
    fn a_spin_value_is_a_whole_count_of_columns_from_one_to_32() {
        assert_eq!(columns(4.4), 4);
        assert_eq!(columns(4.6), 5);
        assert_eq!(columns(0.0), 1);
        assert_eq!(columns(-3.0), 1);
        assert_eq!(columns(99.0), 32);
    }

    #[test]
    fn an_indent_as_wide_as_a_tab_is_written_as_the_tab_width() {
        assert_eq!(indent_width(8, 8), -1);
        assert_eq!(indent_width(4, 8), 4);
    }

    #[test]
    fn the_tab_width_is_shown_for_an_indent_of_the_tab_width() {
        assert_eq!(shown_indent_width(-1, 8), 8);
        assert_eq!(shown_indent_width(0, 4), 4);
        assert_eq!(shown_indent_width(2, 8), 2);
    }

    #[test]
    fn the_line_ends_and_their_names_pair_up() {
        assert_eq!(NEWLINES.len(), NEWLINE_NAMES.len());
        assert_eq!(NEWLINE_NAMES[0], messages::LINE_FEED);
        assert_eq!(INDENT_NAMES[0], messages::SPACE);
    }
}
