// SPDX-License-Identifier: GPL-3.0-or-later

//! The history's subclass.

use std::cell::RefCell;

use adw::subclass::prelude::*;
use gtk::prelude::*;

use crate::history_entry::HistoryEntry;
use crate::history_item::HistoryItem;

/// The history's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate)]
#[template(file = "../../data/ui/history_view.ui")]
pub struct HistoryView {
    /// Scrolls the rows.
    #[template_child]
    pub(super) scrolled_window: TemplateChild<gtk::ScrolledWindow>,
    /// The rows.
    #[template_child]
    pub(super) listbox: TemplateChild<gtk::ListBox>,
    /// The solves, oldest first, which the rows are made from.
    #[template_child]
    pub(super) items: TemplateChild<gio::ListStore>,
    /// The equation of the last row, which a repeated solve does not add
    /// again, as upstream.
    pub(super) last_equation: RefCell<Option<String>>,
}

#[glib::object_subclass]
impl ObjectSubclass for HistoryView {
    const NAME: &'static str = "AtomosCalculatorHistoryView";
    type Type = super::HistoryView;
    type ParentType = adw::Bin;

    fn class_init(class: &mut Self::Class) {
        HistoryEntry::ensure_type();
        HistoryItem::ensure_type();
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

impl ObjectImpl for HistoryView {
    fn constructed(&self) {
        self.parent_constructed();
        self.listbox.bind_model(Some(&*self.items), super::entry_of);
    }
}

impl WidgetImpl for HistoryView {}

impl BinImpl for HistoryView {}
