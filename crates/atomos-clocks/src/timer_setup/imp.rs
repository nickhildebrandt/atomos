// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/timer-setup.vala`, `data/ui/timer-setup.ui`; ported to Rust as
//! gtk-rs's subclass.
//!
//! The timer setup's subclass.

use std::sync::LazyLock;

use glib::prelude::*;
use glib::subclass::Signal;
use gtk::subclass::prelude::*;

/// The timer setup's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate)]
#[template(file = "../../data/ui/timer_setup.ui")]
pub struct TimerSetup {
    /// The fields of the time, kept left to right.
    #[template_child]
    pub(super) time_grid: TemplateChild<gtk::Grid>,
    /// The hours.
    #[template_child]
    pub(super) h_spinbutton: TemplateChild<gtk::SpinButton>,
    /// The minutes.
    #[template_child]
    pub(super) m_spinbutton: TemplateChild<gtk::SpinButton>,
    /// The seconds.
    #[template_child]
    pub(super) s_spinbutton: TemplateChild<gtk::SpinButton>,
}

#[glib::object_subclass]
impl ObjectSubclass for TimerSetup {
    const NAME: &'static str = "AtomosClocksTimerSetup";
    type Type = super::TimerSetup;
    type ParentType = gtk::Box;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
        class.install_action(
            "timer-setup.start-timer",
            Some(glib::VariantTy::INT32),
            |setup, _, minutes| {
                // GTK hands the action a 32-bit integer, as its type says.
                setup.quick_start(
                    minutes
                        .and_then(glib::Variant::get::<i32>)
                        .unwrap_or_default(),
                );
            },
        );
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

impl ObjectImpl for TimerSetup {
    fn signals() -> &'static [Signal] {
        static SIGNALS: LazyLock<Vec<Signal>> = LazyLock::new(|| {
            vec![
                // The duration the fields hold changed; in seconds.
                Signal::builder("duration-changed")
                    .param_types([u32::static_type()])
                    .build(),
                // A quick start was chosen: the timer is to start.
                Signal::builder("start-timer").build(),
            ]
        });
        SIGNALS.as_ref()
    }

    fn constructed(&self) {
        self.parent_constructed();
        self.obj().wire();
    }
}

impl WidgetImpl for TimerSetup {}
impl BoxImpl for TimerSetup {}
