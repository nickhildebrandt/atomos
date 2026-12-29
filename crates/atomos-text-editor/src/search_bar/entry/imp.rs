// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-search-entry.c`; ported to Rust as a gtk-rs
//! subclass.
//!
//! The search entry's subclass: its template's children and the count it
//! shows.

use std::cell::Cell;

use gtk::prelude::*;
use gtk::subclass::prelude::*;

use crate::messages::translated;

/// The search entry's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate)]
#[template(file = "../../../data/ui/search_entry.ui")]
pub struct SearchEntry {
    /// The text searched for.
    #[template_child]
    pub(super) text: TemplateChild<gtk::Text>,
    /// The position of the selected match and the count: "2 of 5".
    #[template_child]
    pub(super) info: TemplateChild<gtk::Label>,
    /// Clears the text, shown while there is text.
    #[template_child]
    pub(super) clear: TemplateChild<gtk::Image>,
    /// The click on the clearing icon.
    #[template_child]
    pub(super) clear_click: TemplateChild<gtk::GestureClick>,
    /// How many matches the text has.
    pub(super) occurrence_count: Cell<u32>,
    /// Which match the selection is, from one; 0 where it is none, -1 where
    /// nothing is selected.
    pub(super) occurrence_position: Cell<i32>,
    /// Whether the search is invalid: no match, or a regular expression
    /// that does not compile.
    pub(super) invalid: Cell<bool>,
}

#[glib::object_subclass]
impl ObjectSubclass for SearchEntry {
    const NAME: &'static str = "AtomosTextEditorSearchEntry";
    type Type = super::SearchEntry;
    type ParentType = gtk::Widget;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
        class.set_layout_manager_type::<gtk::BoxLayout>();
        // The look of an entry, as upstream, around a GtkText of its own.
        class.set_css_name("entry");
        class.set_accessible_role(gtk::AccessibleRole::Group);
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

impl ObjectImpl for SearchEntry {
    fn constructed(&self) {
        self.parent_constructed();
        self.occurrence_position.set(-1);
        // The name the text box is said by (upstream sets it in code too):
        // the placeholder vanishes once there is text.
        self.text
            .update_property(&[gtk::accessible::Property::Label(&translated(
                atomos_desktop_kit::translation::SEARCH,
            ))]);
        self.obj().wire();
    }

    fn dispose(&self) {
        self.dispose_template();
        // The icon is no template child of its own: unparented here.
        while let Some(child) = gtk::prelude::WidgetExt::first_child(&*self.obj()) {
            gtk::prelude::WidgetExt::unparent(&child);
        }
    }
}

impl WidgetImpl for SearchEntry {
    fn grab_focus(&self) -> bool {
        self.text.grab_focus()
    }
}
