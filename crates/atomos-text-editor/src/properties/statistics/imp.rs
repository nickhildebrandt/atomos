// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-document-statistics.c`; ported to Rust as a
//! gtk-rs subclass.
//!
//! The statistics' subclass.

use std::cell::{Cell, RefCell};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use gtk::prelude::*;
use gtk::subclass::prelude::*;

use crate::document::Document;

/// The statistics' subclass.
#[derive(Debug, Default, glib::Properties)]
#[properties(wrapper_type = super::Statistics)]
pub struct Statistics {
    /// The document's characters.
    #[property(name = "n-chars", get)]
    pub(super) characters: Cell<u64>,
    /// The document's lines.
    #[property(name = "n-lines", get)]
    pub(super) lines: Cell<u64>,
    /// The document's characters that are not white space.
    #[property(name = "n-printable", get)]
    pub(super) printable: Cell<u64>,
    /// The document's characters of white space.
    #[property(name = "n-spaces", get)]
    pub(super) spaces: Cell<u64>,
    /// The document's words.
    #[property(name = "n-words", get)]
    pub(super) words: Cell<u64>,
    /// The document counted.
    pub(super) document: glib::WeakRef<Document>,
    /// The handler that hears the document change, to be disconnected when
    /// another document is counted.
    pub(super) changed: RefCell<Option<(glib::WeakRef<Document>, glib::SignalHandlerId)>>,
    /// Whether the counts are shown, and so kept current.
    pub(super) active: Cell<bool>,
    /// Whether the document changed since it was last counted.
    pub(super) stale: Cell<bool>,
    /// The count due after the document's last change.
    pub(super) queued: RefCell<Option<glib::SourceId>>,
    /// The number of the last count started; a count that ends after a
    /// later one started is not shown.
    pub(super) generation: Cell<u64>,
    /// The flag that stops the count that runs.
    pub(super) cancel: RefCell<Arc<AtomicBool>>,
}

#[glib::object_subclass]
impl ObjectSubclass for Statistics {
    const NAME: &'static str = "AtomosTextEditorStatistics";
    type Type = super::Statistics;
}

#[glib::derived_properties]
impl ObjectImpl for Statistics {
    fn dispose(&self) {
        self.obj().set_document(None);
    }
}
