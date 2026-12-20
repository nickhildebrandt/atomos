// SPDX-License-Identifier: GPL-3.0-or-later

//! The stopwatch face's subclass.

use std::cell::{Cell, OnceCell, RefCell};

use atomos_clocks_model::stopwatch::Stopwatch;
use glib::prelude::*;
use gtk::prelude::*;
use gtk::subclass::prelude::*;

use crate::clock::Clock;

/// The stopwatch face's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::StopwatchFace)]
#[template(file = "../../data/ui/stopwatch_face.ui")]
pub struct StopwatchFace {
    /// The box of the time and the laps.
    #[template_child]
    pub(super) container: TemplateChild<gtk::Box>,
    /// The time's labels.
    #[template_child]
    pub(super) time_container: TemplateChild<gtk::Box>,
    /// The laps, revealed from the first.
    #[template_child]
    pub(super) laps_revealer: TemplateChild<gtk::Revealer>,
    /// The list of laps.
    #[template_child]
    pub(super) laps_list: TemplateChild<gtk::ListBox>,
    /// Start, Pause or Resume.
    #[template_child]
    pub(super) start_btn: TemplateChild<gtk::Button>,
    /// Lap or Clear.
    #[template_child]
    pub(super) clear_btn: TemplateChild<gtk::Button>,
    /// The stopwatch.
    pub(super) stopwatch: RefCell<Stopwatch>,
    /// The laps' items, the newest first.
    pub(super) laps: OnceCell<gio::ListStore>,
    /// The frame callback that redraws the time while it runs and shows.
    pub(super) ticking: RefCell<Option<gtk::TickCallbackId>>,
    /// The clock it counts by.
    pub(super) clock: OnceCell<Clock>,
    /// The hours shown.
    #[property(get)]
    pub(super) hours: RefCell<String>,
    /// The minutes shown.
    #[property(get)]
    pub(super) minutes: RefCell<String>,
    /// The seconds shown.
    #[property(get)]
    pub(super) seconds: RefCell<String>,
    /// The tenth shown.
    #[property(get)]
    pub(super) tenths: RefCell<String>,
    /// The first button's label.
    #[property(get)]
    pub(super) primary_label: RefCell<String>,
    /// The second button's label.
    #[property(get)]
    pub(super) secondary_label: RefCell<String>,
    /// Whether the time is drawn smaller, as the window's compact
    /// breakpoint sets it.
    #[property(get, set)]
    pub(super) compact: Cell<bool>,
}

#[glib::object_subclass]
impl ObjectSubclass for StopwatchFace {
    const NAME: &'static str = "AtomosClocksStopwatchFace";
    type Type = super::StopwatchFace;
    type ParentType = gtk::Box;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
        class.install_action("stopwatch.primary", None, |face, _, _| face.primary());
        class.install_action("stopwatch.secondary", None, |face, _, _| face.secondary());
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for StopwatchFace {
    fn constructed(&self) {
        self.parent_constructed();
        self.obj().wire();
    }
}

impl WidgetImpl for StopwatchFace {
    fn map(&self) {
        self.parent_map();
        self.obj().follow();
    }

    fn unmap(&self) {
        self.parent_unmap();
        self.obj().follow();
    }

    fn grab_focus(&self) -> bool {
        self.start_btn.grab_focus()
    }
}

impl BoxImpl for StopwatchFace {}
