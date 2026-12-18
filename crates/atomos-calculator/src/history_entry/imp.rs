// SPDX-License-Identifier: GPL-3.0-or-later

//! The history row's subclass.

use std::cell::OnceCell;

use gtk::prelude::*;
use gtk::subclass::prelude::*;

/// The history row's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::HistoryEntry)]
#[template(file = "../../data/ui/history_entry.ui")]
pub struct HistoryEntry {
    /// The row's grid.
    #[template_child]
    pub(super) grid: TemplateChild<gtk::Grid>,
    /// The equation.
    #[template_child]
    pub(super) equation_label: TemplateChild<gtk::Label>,
    /// The answer.
    #[template_child]
    pub(super) answer_label: TemplateChild<gtk::Label>,
    /// The solve the row shows.
    #[property(get, set, construct_only)]
    pub(super) item: OnceCell<crate::history_item::HistoryItem>,
}

#[glib::object_subclass]
impl ObjectSubclass for HistoryEntry {
    const NAME: &'static str = "AtomosCalculatorHistoryEntry";
    type Type = super::HistoryEntry;
    type ParentType = gtk::ListBoxRow;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
        class.bind_template_instance_callbacks();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for HistoryEntry {
    fn constructed(&self) {
        self.parent_constructed();
        self.obj().bind();
        for widget in [
            self.grid.upcast_ref::<gtk::Widget>(),
            self.equation_label.upcast_ref(),
            self.answer_label.upcast_ref(),
        ] {
            widget.set_direction(gtk::TextDirection::Ltr);
        }
    }
}

impl WidgetImpl for HistoryEntry {}

impl ListBoxRowImpl for HistoryEntry {}
