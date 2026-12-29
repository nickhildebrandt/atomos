// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-sidebar-item.c`; ported to Rust as a gtk-rs
//! subclass.
//!
//! The recent document's subclass.

use std::cell::{Cell, RefCell};

use atomos_text_editor_model::search::Keywords;
use gtk::prelude::*;
use gtk::subclass::prelude::*;

/// The recent document's subclass.
#[derive(Debug, Default, glib::Properties)]
#[properties(wrapper_type = super::Recent)]
pub struct Recent {
    /// The file, where the document has one; a draft has none.
    #[property(get, construct_only, nullable)]
    pub(super) file: RefCell<Option<gio::File>>,
    /// The name of the document's draft, where it is a draft that is open.
    #[property(get, set = Self::set_draft_id, explicit_notify, nullable)]
    /// What `app.remove-recent` is told to forget: the file's URI, else
    /// the draft's name.
    #[property(name = "key", get = |imp: &Self| imp.key(), type = String)]
    pub(super) draft_id: RefCell<Option<String>>,
    /// The title the row shows: the file's name, or the draft's title.
    #[property(get, set = Self::set_title, explicit_notify)]
    pub(super) title: RefCell<String>,
    /// The directory the file is in, the home directory written as `~`; a
    /// draft's word for itself. Fixed with the file.
    #[property(get)]
    pub(super) directory: RefCell<String>,
    /// Where the file is, whole, for the row's tooltip: its path, or its
    /// URI where it is not local; empty for a draft.
    #[property(get)]
    pub(super) location: RefCell<String>,
    /// When the document was last used, where that is known.
    #[property(get, set = Self::set_used, explicit_notify, nullable)]
    /// How long ago the document was used, in words ("Yesterday"); empty
    /// where that is not known. Derived from `used` and the clock.
    #[property(name = "age", get = |imp: &Self| super::age_text(imp.used.borrow().as_ref()), type = String)]
    pub(super) used: RefCell<Option<glib::DateTime>>,
    /// Whether the document has changes that are not saved.
    #[property(get, set = Self::set_is_modified, explicit_notify)]
    pub(super) is_modified: Cell<bool>,
    /// The title and the directory folded for the search, made when first
    /// searched and again after the title changes (upstream's `keywords`).
    pub(super) keywords: RefCell<Option<Keywords>>,
}

#[glib::object_subclass]
impl ObjectSubclass for Recent {
    const NAME: &'static str = "AtomosTextEditorRecent";
    type Type = super::Recent;
}

#[glib::derived_properties]
impl ObjectImpl for Recent {
    fn constructed(&self) {
        self.parent_constructed();
        let file = self.file.borrow().clone();
        if let Some(file) = file {
            self.directory.replace(super::directory_of(&file));
            self.location.replace(super::location_of(&file));
        } else {
            self.directory
                .replace(crate::messages::translated(crate::messages::DRAFT));
        }
    }
}

impl Recent {
    /// What `app.remove-recent` is told to forget.
    fn key(&self) -> String {
        if let Some(file) = self.file.borrow().as_ref() {
            return file.uri().to_string();
        }
        self.draft_id.borrow().clone().unwrap_or_default()
    }

    /// Sets the draft's name, notifying where it changes.
    fn set_draft_id(&self, draft_id: Option<String>) {
        if *self.draft_id.borrow() != draft_id {
            self.draft_id.replace(draft_id);
            let object = self.obj();
            object.notify_draft_id();
            object.notify_key();
        }
    }

    /// Sets the title, notifying where it changes; the search's keywords
    /// are made again from it.
    fn set_title(&self, title: String) {
        if *self.title.borrow() != title {
            self.title.replace(title);
            self.keywords.replace(None);
            self.obj().notify_title();
        }
    }

    /// Sets when the document was last used, notifying it and its age.
    fn set_used(&self, used: Option<glib::DateTime>) {
        if *self.used.borrow() != used {
            self.used.replace(used);
            let object = self.obj();
            object.notify_used();
            object.notify_age();
        }
    }

    /// Sets whether the document has unsaved changes, notifying where it
    /// changes.
    fn set_is_modified(&self, is_modified: bool) {
        if self.is_modified.replace(is_modified) != is_modified {
            self.obj().notify_is_modified();
        }
    }
}
