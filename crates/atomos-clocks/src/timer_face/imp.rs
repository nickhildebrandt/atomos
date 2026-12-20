// SPDX-License-Identifier: GPL-3.0-or-later

//! The timer face's subclass.

use std::cell::{Cell, OnceCell};

use adw::subclass::prelude::*;
use glib::prelude::*;
use gtk::prelude::*;

use crate::alarm_service::AlarmService;
use crate::clock::Clock;
use crate::timer_setup::TimerSetup;

/// The timer face's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::TimerFace)]
#[template(file = "../../data/ui/timer_face.ui")]
pub struct TimerFace {
    /// The setup page or the list.
    #[template_child]
    pub(super) stack: TemplateChild<adw::ViewStack>,
    /// The setup of the first timer.
    #[template_child]
    pub(super) timer_setup: TemplateChild<TimerSetup>,
    /// Its Start.
    #[template_child]
    pub(super) start_button: TemplateChild<gtk::Button>,
    /// The list of timers.
    #[template_child]
    pub(super) timers_list: TemplateChild<gtk::ListBox>,
    /// The timers, in the order they were added.
    pub(super) timers: OnceCell<gio::ListStore>,
    /// The order of the list, which changes with the timers' states.
    pub(super) sorter: OnceCell<gtk::CustomSorter>,
    /// The clock they count by.
    pub(super) clock: OnceCell<Clock>,
    /// The alarm service, which holds them.
    pub(super) service: OnceCell<AlarmService>,
    /// Whether there are timers.
    #[property(get)]
    pub(super) has_timers: Cell<bool>,
    /// Whether a timer runs.
    #[property(get)]
    pub(super) running: Cell<bool>,
}

#[glib::object_subclass]
impl ObjectSubclass for TimerFace {
    const NAME: &'static str = "AtomosClocksTimerFace";
    type Type = super::TimerFace;
    type ParentType = adw::Bin;

    fn class_init(class: &mut Self::Class) {
        TimerSetup::ensure_type();
        class.bind_template();
        class.install_action("timer.start", None, |face, _, _| face.start_set_up());
        class.install_action(
            "timer.remove",
            Some(glib::VariantTy::STRING),
            |face, _, timer| {
                // GTK hands the action a string, as its type says.
                face.remove(timer.and_then(glib::Variant::str).unwrap_or_default());
            },
        );
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for TimerFace {
    fn constructed(&self) {
        self.parent_constructed();
        self.obj().wire();
    }
}

impl WidgetImpl for TimerFace {
    fn grab_focus(&self) -> bool {
        if self.obj().has_timers() {
            return false;
        }
        self.start_button.grab_focus()
    }
}

impl BinImpl for TimerFace {}
