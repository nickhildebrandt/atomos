// SPDX-License-Identifier: GPL-3.0-or-later

//! The timer row's subclass.

use std::cell::OnceCell;

use glib::prelude::*;
use gtk::subclass::prelude::*;

use crate::timer_item::TimerItem;

/// The timer row's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::TimerRow)]
#[template(file = "../../data/ui/timer_row.ui")]
pub struct TimerRow {
    /// The countdown.
    #[template_child]
    pub(super) countdown_label: TemplateChild<gtk::Label>,
    /// The title, shown while it has one or the timer is stopped.
    #[template_child]
    pub(super) name_revealer: TemplateChild<gtk::Revealer>,
    /// The title's entry or its label.
    #[template_child]
    pub(super) name_stack: TemplateChild<gtk::Stack>,
    /// The title's entry.
    #[template_child]
    pub(super) title: TemplateChild<gtk::Entry>,
    /// The title's label.
    #[template_child]
    pub(super) timer_name: TemplateChild<gtk::Label>,
    /// Start or Pause.
    #[template_child]
    pub(super) start_stack: TemplateChild<gtk::Stack>,
    /// Reset, or nothing.
    #[template_child]
    pub(super) reset_stack: TemplateChild<gtk::Stack>,
    /// Delete, or nothing.
    #[template_child]
    pub(super) delete_stack: TemplateChild<gtk::Stack>,
    /// The button that removes the timer.
    #[template_child]
    pub(super) delete_button: TemplateChild<gtk::Button>,
    /// The blink of a paused countdown.
    pub(super) blink: OnceCell<adw::TimedAnimation>,
    /// The timer the row shows.
    #[property(get, set, construct_only)]
    pub(super) item: OnceCell<TimerItem>,
}

#[glib::object_subclass]
impl ObjectSubclass for TimerRow {
    const NAME: &'static str = "AtomosClocksTimerRow";
    type Type = super::TimerRow;
    type ParentType = gtk::ListBoxRow;

    fn class_init(class: &mut Self::Class) {
        TimerItem::ensure_type();
        class.bind_template();
        class.install_action("timer-row.start", None, |row, _, _| row.item().start());
        class.install_action("timer-row.pause", None, |row, _, _| row.item().pause());
        class.install_action("timer-row.reset", None, |row, _, _| row.item().reset());
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for TimerRow {
    fn constructed(&self) {
        self.parent_constructed();
        self.obj().bind();
    }
}

impl WidgetImpl for TimerRow {
    fn map(&self) {
        self.parent_map();
        self.obj().item().set_visible(true);
    }

    fn unmap(&self) {
        self.parent_unmap();
        self.obj().item().set_visible(false);
    }
}

impl ListBoxRowImpl for TimerRow {}
