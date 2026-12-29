// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-properties.c`; ported to Rust as a gtk-rs
//! subclass.
//!
//! The properties' subclass.

use std::cell::{Cell, RefCell};
use std::marker::PhantomData;

use gtk::prelude::*;
use gtk::subclass::prelude::*;
use sourceview5::prelude::*;

use super::statistics::Statistics;
use crate::document::{Document, display_name};
use crate::messages::{self, translated};
use crate::page::Page;
use crate::page_settings::PageSettings;

/// The properties' subclass.
#[derive(Debug, glib::Properties)]
#[properties(wrapper_type = super::Properties)]
pub struct Properties {
    /// The page whose properties are shown.
    #[property(get, set = Self::set_page, explicit_notify, nullable)]
    pub(super) page: RefCell<Option<Page>>,
    /// The counts of the page's document.
    #[property(get)]
    pub(super) statistics: Statistics,
    /// The columns a tab spans, as the spin row edits them.
    #[property(get)]
    pub(super) tab_width: gtk::Adjustment,
    /// The columns of one level of indentation, as the spin row edits them.
    #[property(get)]
    pub(super) indent_width: gtk::Adjustment,
    /// The names of the line ends.
    #[property(get)]
    pub(super) newlines: gtk::StringList,
    /// The names of the characters a level of indentation is made of.
    #[property(get)]
    pub(super) indent_styles: gtk::StringList,
    /// The name of the document's file, or "Not saved yet" for a draft.
    #[property(name = "name", get = Self::name, type = String)]
    pub(super) name_: PhantomData<String>,
    /// The folder of the document's file, or "Draft".
    #[property(name = "directory", get = Self::directory, type = String)]
    pub(super) directory_: PhantomData<String>,
    /// Whether the document has a file whose folder can be opened.
    #[property(name = "can-open", get = Self::can_open, type = bool)]
    pub(super) can_open_: PhantomData<bool>,
    /// The name of the document's language, or "Plain Text".
    #[property(name = "language-name", get = Self::language_name, type = String)]
    pub(super) language_name_: PhantomData<String>,
    /// The encoding the document's file was read in, or last saved in,
    /// said as such; a dash for a draft, which has no file to read again.
    #[property(name = "encoding-name", get = Self::encoding_name, type = String)]
    pub(super) encoding_name_: PhantomData<String>,
    /// The position of the document's line end in [`Self::newlines`].
    #[property(
        name = "newline-index",
        get = Self::newline_index,
        set = Self::set_newline_index,
        type = u32,
        explicit_notify
    )]
    pub(super) newline_index_: PhantomData<u32>,
    /// The position of the page's indentation character in
    /// [`Self::indent_styles`].
    #[property(
        name = "indent-style-index",
        get = Self::indent_style_index,
        set = Self::set_indent_style_index,
        type = u32,
        explicit_notify
    )]
    pub(super) indent_style_index_: PhantomData<u32>,
    /// Whether a new line takes the indentation of the line before it.
    #[property(
        name = "auto-indent",
        get = Self::auto_indent,
        set = Self::set_auto_indent,
        type = bool,
        explicit_notify
    )]
    pub(super) auto_indent_: PhantomData<bool>,
    /// The handlers that hear the page's document and settings, to be
    /// disconnected when another page is shown.
    pub(super) handlers: RefCell<Vec<(glib::Object, glib::SignalHandlerId)>>,
    /// The binding of the tab width's spin row to the page's settings.
    pub(super) tab_width_binding: RefCell<Option<glib::Binding>>,
    /// Whether the indent width is being written, so that the write does
    /// not echo back.
    pub(super) writing_indent: Cell<bool>,
}

impl Default for Properties {
    fn default() -> Self {
        Self {
            page: RefCell::new(None),
            statistics: Statistics::new(),
            tab_width: super::columns_adjustment(),
            indent_width: super::columns_adjustment(),
            newlines: super::translated_list(&super::NEWLINE_NAMES),
            indent_styles: super::translated_list(&super::INDENT_NAMES),
            name_: PhantomData,
            directory_: PhantomData,
            can_open_: PhantomData,
            language_name_: PhantomData,
            encoding_name_: PhantomData,
            newline_index_: PhantomData,
            indent_style_index_: PhantomData,
            auto_indent_: PhantomData,
            handlers: RefCell::new(Vec::new()),
            tab_width_binding: RefCell::new(None),
            writing_indent: Cell::new(false),
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for Properties {
    const NAME: &'static str = "AtomosTextEditorProperties";
    type Type = super::Properties;
}

#[glib::derived_properties]
impl ObjectImpl for Properties {
    fn constructed(&self) {
        self.parent_constructed();
        self.obj().follow_indent_width();
    }

    fn dispose(&self) {
        self.obj().set_page(None::<&Page>);
    }
}

impl Properties {
    /// Shows the properties of `page`.
    fn set_page(&self, page: Option<Page>) {
        if *self.page.borrow() == page {
            return;
        }
        self.page.replace(page);
        self.obj().page_changed();
    }

    /// The page's document, if a page is shown.
    fn document(&self) -> Option<Document> {
        self.page.borrow().as_ref().map(Page::document)
    }

    /// The page's settings, if a page is shown.
    fn settings(&self) -> Option<PageSettings> {
        self.page.borrow().as_ref().map(Page::page_settings)
    }

    /// The document's file name: "Not saved yet" for a draft, which has
    /// no location either (the panel hides its row); nothing without a
    /// page.
    fn name(&self) -> String {
        self.document().map_or_else(String::new, |document| {
            document.file().map_or_else(
                || translated(messages::NOT_SAVED_YET),
                |file| display_name(&file),
            )
        })
    }

    /// The document's folder: its path where it is local, its address
    /// where it is not, "Draft" for a draft; nothing without a page.
    fn directory(&self) -> String {
        self.document().map_or_else(String::new, |document| {
            super::directory_of(document.file().as_ref())
        })
    }

    /// Whether the document has a file whose folder can be opened.
    fn can_open(&self) -> bool {
        self.document()
            .and_then(|document| document.file())
            .is_some()
    }

    /// The name of the document's language, or "Plain Text".
    fn language_name(&self) -> String {
        self.document()
            .and_then(|document| document.language())
            .map_or_else(
                || translated(messages::PLAIN_TEXT),
                |language| language.name().to_string(),
            )
    }

    /// The encoding the document's file was read in, or last saved in,
    /// by its name; a dash for a draft. Where bytes are shown as their
    /// codes, the whole of it, which the info bar says in one short
    /// sentence (the coordinator's ruling of 2026-12-30: the detail in the
    /// row that chooses the encoding).
    fn encoding_name(&self) -> String {
        self.document()
            .filter(|document| document.file().is_some())
            .map_or_else(
                || super::NO_ENCODING.to_owned(),
                |document| {
                    let said = if document.shows_codes() {
                        messages::BYTES_SHOWN
                    } else if document.charset_written() {
                        messages::SAVED_AS
                    } else {
                        messages::READ_AS
                    };
                    messages::filled(
                        said,
                        &[&crate::encoding_dialog::name_of(&document.charset())],
                    )
                },
            )
    }

    /// The position of the document's line end, or none.
    fn newline_index(&self) -> u32 {
        self.document()
            .and_then(|document| {
                super::NEWLINES
                    .iter()
                    .position(|kind| *kind == document.newline_type())
            })
            .and_then(|position| u32::try_from(position).ok())
            .unwrap_or(gtk::INVALID_LIST_POSITION)
    }

    /// Chooses the line end the document is saved with.
    fn set_newline_index(&self, index: u32) {
        let kind = usize::try_from(index)
            .ok()
            .and_then(|index| super::NEWLINES.get(index));
        if let (Some(document), Some(kind)) = (self.document(), kind) {
            document.set_newline_type(*kind);
        }
    }

    /// The position of the page's indentation character: spaces first,
    /// then tabs, as upstream lists them; none without a page.
    fn indent_style_index(&self) -> u32 {
        self.settings()
            .map_or(gtk::INVALID_LIST_POSITION, |settings| {
                u32::from(!settings.settings().insert_spaces_instead_of_tabs)
            })
    }

    /// Chooses the page's indentation character.
    fn set_indent_style_index(&self, index: u32) {
        if let Some(settings) = self.settings()
            && usize::try_from(index).is_ok_and(|index| index < super::INDENT_NAMES.len())
        {
            let spaces = index == 0;
            if settings.settings().insert_spaces_instead_of_tabs != spaces {
                settings.set_property("insert-spaces-instead-of-tabs", spaces);
            }
        }
    }

    /// Whether the page indents new lines.
    fn auto_indent(&self) -> bool {
        self.settings()
            .is_some_and(|settings| settings.settings().auto_indent)
    }

    /// Chooses whether the page indents new lines.
    fn set_auto_indent(&self, auto_indent: bool) {
        if let Some(settings) = self.settings()
            && settings.settings().auto_indent != auto_indent
        {
            settings.set_property("auto-indent", auto_indent);
        }
    }
}
