// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/timer-face.vala`, `data/ui/timer-face.ui`; ported to Rust as
//! gtk-rs's subclass, its empty page the kit's empty state.
//!
//! The timer face's subclass.

#![expect(
    clippy::disallowed_types,
    reason = "the template's stack, held by its widget's struct and given its kind by atomos_desktop_kit::motion as the widget is constructed (rulebook R20.8); the module's, since gtk4-macros' CompositeTemplate names each child's type again in an impl of its own"
)]

use std::cell::{Cell, OnceCell};

use adw::subclass::prelude::*;
use atomos_desktop_kit::empty_state::EmptyState;
use atomos_desktop_kit::motion;
use glib::prelude::*;
use gtk::prelude::*;

use crate::alarm_service::AlarmService;
use crate::clock::Clock;
use crate::selection::Selection;

/// The timer face's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::TimerFace)]
#[template(file = "../../data/ui/timer_face.ui")]
pub struct TimerFace {
    /// The empty page or the list.
    #[template_child]
    pub(super) stack: TemplateChild<adw::ViewStack>,
    /// The empty page.
    #[template_child]
    pub(super) empty_view: TemplateChild<EmptyState>,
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
    /// Whether it selects, and how many of its items are selected.
    pub(super) selection: Selection,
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
        EmptyState::ensure_type();
        class.bind_template();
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
        motion::content(&self.stack);
        self.obj().wire();
    }
}

impl WidgetImpl for TimerFace {
    fn grab_focus(&self) -> bool {
        if self
            .timers
            .get()
            .is_some_and(|timers| timers.n_items() != 0)
        {
            return false;
        }
        self.empty_view.grab_focus()
    }
}

impl BinImpl for TimerFace {}
