// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-sidebar-row.c`; ported to Rust as a gtk-rs
//! subclass.
//!
//! The recent document row's subclass.

#![expect(
    clippy::disallowed_types,
    reason = "the template's stack, held by its widget's struct and given its kind by atomos_desktop_kit::motion as the widget is constructed (rulebook R20.8); the module's, since gtk4-macros' CompositeTemplate names each child's type again in an impl of its own"
)]

use std::cell::RefCell;

use adw::subclass::prelude::*;
use gtk::prelude::*;

use crate::recent::Recent;

/// The recent document row's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::RecentRow)]
#[template(file = "../../data/ui/recent_row.ui")]
pub struct RecentRow {
    /// The mark of unsaved changes, or nothing.
    #[template_child]
    pub(super) stack: TemplateChild<gtk::Stack>,
    /// The document's title.
    #[template_child]
    pub(super) title: TemplateChild<gtk::Inscription>,
    /// The directory the document is in.
    #[template_child]
    pub(super) subtitle: TemplateChild<gtk::Inscription>,
    /// The button that forgets the document, or deletes its draft.
    #[template_child]
    pub(super) remove: TemplateChild<gtk::Button>,
    /// The recent document the row shows.
    #[property(get, set = Self::set_item, explicit_notify, nullable)]
    pub(super) item: RefCell<Option<Recent>>,
    /// The search as it was typed, whose matches the row highlights;
    /// empty for none.
    #[property(get, set = Self::set_query, explicit_notify)]
    pub(super) query: RefCell<String>,
    /// The handler that highlights the title again when it changes.
    pub(super) title_handler: RefCell<Option<glib::SignalHandlerId>>,
    /// The list's item that holds the row, for the row's position.
    pub(super) list_item: glib::WeakRef<gtk::ListItem>,
}

#[glib::object_subclass]
impl ObjectSubclass for RecentRow {
    const NAME: &'static str = "AtomosTextEditorRecentRow";
    type Type = super::RecentRow;
    type ParentType = adw::Bin;

    fn class_init(class: &mut Self::Class) {
        Recent::ensure_type();
        class.bind_template();
        class.bind_template_instance_callbacks();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for RecentRow {
    fn constructed(&self) {
        self.parent_constructed();
        atomos_desktop_kit::motion::instant(&self.stack);
        self.obj().name_removal();
    }

    fn dispose(&self) {
        self.disconnect_item();
    }
}

impl WidgetImpl for RecentRow {}

impl BinImpl for RecentRow {}

impl RecentRow {
    /// Shows `item`, highlights the search in it, and names what its
    /// button does to it.
    fn set_item(&self, item: Option<Recent>) {
        if *self.item.borrow() == item {
            return;
        }
        self.disconnect_item();
        if let Some(item) = &item {
            self.title_handler
                .replace(Some(self.obj().follow_title(item)));
        }
        self.item.replace(item);
        let row = self.obj();
        row.notify_item();
        row.highlight();
        row.name_removal();
    }

    /// Sets the search whose matches are highlighted.
    fn set_query(&self, query: String) {
        if *self.query.borrow() != query {
            self.query.replace(query);
            let row = self.obj();
            row.notify_query();
            row.highlight();
        }
    }

    /// Stops following the item's title.
    fn disconnect_item(&self) {
        if let (Some(handler), Some(item)) =
            (self.title_handler.take(), self.item.borrow().as_ref())
        {
            item.disconnect(handler);
        }
    }
}
