// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-sidebar-row.c`; ported to Rust, bound to its item
//! in the template, the document's age shown.
//!
//! A row of the open popover: a recent document's title and directory, how
//! long ago it was used, a dot where it has unsaved changes, and a button
//! that forgets it -- "Remove From List" -- or, for a draft without a file,
//! deletes the draft once the person agrees -- "Delete Draft" (GNOME Text
//! Editor's `EditorSidebarRow`, `src/editor-sidebar-row.c`, whose
//! button said "Remove" for both and deleted a draft unasked).
//!
//! What the row shows is bound to its [`Recent`] in the template; the
//! remove button names `app.remove-recent` with the item's key as its
//! target. The highlight of the search in the title and the directory is
//! the one value written in code (see `RecentRow::highlight`).

mod imp;

use std::ops::Range;

use atomos_matching::Pattern;
use atomos_text_editor_model::search;
use gtk::prelude::*;
use gtk::subclass::prelude::*;

use crate::messages::{self, translated};
use crate::recent::Recent;

glib::wrapper! {
    /// A row of the open popover.
    pub struct RecentRow(ObjectSubclass<imp::RecentRow>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl Default for RecentRow {
    fn default() -> Self {
        Self::new()
    }
}

#[gtk::template_callbacks(functions)]
impl RecentRow {
    /// An empty row, which a list's factory gives an item.
    #[must_use]
    pub fn new() -> Self {
        glib::Object::new()
    }

    /// Notes the list's item that holds the row.
    pub fn set_list_item(&self, list_item: Option<&gtk::ListItem>) {
        self.imp().list_item.set(list_item);
    }

    /// The row's position in its list, where it is in one.
    #[must_use]
    pub fn position(&self) -> Option<u32> {
        self.imp()
            .list_item
            .upgrade()
            .map(|list_item| list_item.position())
            .filter(|&position| position != gtk::INVALID_LIST_POSITION)
    }

    /// Highlights the search in `item`'s title again whenever it changes.
    fn follow_title(&self, item: &Recent) -> glib::SignalHandlerId {
        item.connect_title_notify(glib::clone!(
            #[weak(rename_to = row)]
            self,
            move |_| row.highlight()
        ))
    }

    /// Highlights the search in the title and in the directory, each where
    /// the search matches it on its own.
    //
    // A mirror function (R4.5): the search is the popover's, one per
    // window, and the highlight is Pango attributes made from it and the
    // item's text together, which no binding can join.
    fn highlight(&self) {
        let imp = self.imp();
        let pattern = Pattern::new(&imp.query.borrow());
        let item = imp.item.borrow();
        let highlighted = |text: &str| bold(&search::highlighted(text, pattern.as_ref()));
        let (title, directory) = item.as_ref().map_or((None, None), |item: &Recent| {
            (highlighted(&item.title()), highlighted(&item.directory()))
        });
        imp.title.set_attributes(title.as_ref());
        imp.subtitle.set_attributes(directory.as_ref());
    }

    /// Gives the remove button its tooltip and its name, the same words:
    /// "Delete Draft" where the row's document is a draft without a file,
    /// whose removal deletes its text; "Remove From List" for a file, and
    /// for a row of no document.
    //
    // A mirror function (R4.5): an accessible name is no property a
    // binding sets.
    fn name_removal(&self) {
        let imp = self.imp();
        let draft = imp
            .item
            .borrow()
            .as_ref()
            .is_some_and(|item| item.file().is_none());
        let label = if draft {
            messages::DELETE_DRAFT_FROM_LIST
        } else {
            messages::REMOVE_FROM_LIST
        };
        let words = translated(label.message());
        imp.remove.set_tooltip_text(Some(&words));
        imp.remove
            .update_property(&[gtk::accessible::Property::Label(&words)]);
    }

    /// The child of the row's mark that shows whether the document has
    /// unsaved changes.
    #[template_callback]
    fn modified_child(is_modified: bool) -> String {
        if is_modified {
            "modified"
        } else {
            "unmodified"
        }
        .to_owned()
    }

    /// The target of the remove button's action: the item's key.
    #[template_callback]
    fn removal_target(key: &str) -> glib::Variant {
        key.to_variant()
    }
}

/// Pango's attributes that set `ranges` of a text in bold, as GtkSourceView
/// highlights a match; none where nothing is highlighted.
fn bold(ranges: &[Range<usize>]) -> Option<gtk::pango::AttrList> {
    if ranges.is_empty() {
        return None;
    }
    let attributes = gtk::pango::AttrList::new();
    for range in ranges {
        let mut weight = gtk::pango::AttrInt::new_weight(gtk::pango::Weight::Bold);
        weight.set_start_index(u32::try_from(range.start).unwrap_or(u32::MAX));
        weight.set_end_index(u32::try_from(range.end).unwrap_or(u32::MAX));
        attributes.insert(weight);
    }
    Some(attributes)
}
