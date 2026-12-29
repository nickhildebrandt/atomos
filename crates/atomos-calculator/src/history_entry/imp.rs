// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/math-history.vala`; ported to Rust, with a menu that
//! copies, which upstream's rows had none of.
//!
//! The history row's subclass: its labels, its menu, its actions and the
//! gestures that open the menu.

use std::cell::RefCell;

use gtk::prelude::*;
use gtk::subclass::prelude::*;

use crate::history_item::HistoryItem;

/// The history row's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::HistoryEntry)]
#[template(file = "../../data/ui/history_entry.ui")]
pub struct HistoryEntry {
    /// The answer.
    #[template_child]
    pub(super) answer_label: TemplateChild<gtk::Label>,
    /// The equation.
    #[template_child]
    pub(super) equation_label: TemplateChild<gtk::Label>,
    /// The row's menu: Copy Result, Copy Calculation.
    #[template_child]
    pub(super) menu: TemplateChild<gio::MenuModel>,
    /// The solve the row shows; none while the list has not given it one.
    #[property(get, set, nullable)]
    pub(super) item: RefCell<Option<HistoryItem>>,
}

#[glib::object_subclass]
impl ObjectSubclass for HistoryEntry {
    const NAME: &'static str = "AtomosCalculatorHistoryEntry";
    type Type = super::HistoryEntry;
    type ParentType = gtk::Box;

    fn class_init(class: &mut Self::Class) {
        HistoryItem::ensure_type();
        class.bind_template();
        class.install_action("row.copy-result", None, |entry, _, _| {
            entry.copy(HistoryItem::answer);
        });
        class.install_action("row.copy-calculation", None, |entry, _, _| {
            entry.copy(|item| item.calculation().to_string());
        });
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for HistoryEntry {
    fn constructed(&self) {
        self.parent_constructed();
        let entry = self.obj();
        // An equation and its answer read left to right in every language,
        // as upstream's rows.
        for widget in [
            entry.upcast_ref::<gtk::Widget>(),
            self.answer_label.upcast_ref(),
            self.equation_label.upcast_ref(),
        ] {
            widget.set_direction(gtk::TextDirection::Ltr);
        }
        let secondary = gtk::GestureClick::builder()
            .button(gtk::gdk::BUTTON_SECONDARY)
            .build();
        secondary.connect_pressed(glib::clone!(
            #[weak]
            entry,
            move |_, _, x, y| entry.show_menu(Some((x, y)))
        ));
        entry.add_controller(secondary);
        let long = gtk::GestureLongPress::new();
        long.connect_pressed(glib::clone!(
            #[weak]
            entry,
            move |gesture, x, y| {
                // Claimed, so that the press's release does not also use
                // the row: the list activates a row on a single click's
                // release, and a claim cancels the sequence there.
                gesture.set_state(gtk::EventSequenceState::Claimed);
                entry.show_menu(Some((x, y)));
            }
        ));
        entry.add_controller(long);
    }
}

impl WidgetImpl for HistoryEntry {}

impl BoxImpl for HistoryEntry {}
