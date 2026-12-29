// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The stopwatch row's subclass.

#![expect(
    clippy::disallowed_types,
    reason = "the template's stack, held by its widget's struct and given its kind by atomos_desktop_kit::motion as the widget is constructed (rulebook R20.8); the module's, since gtk4-macros' CompositeTemplate names each child's type again in an impl of its own"
)]

use std::cell::{OnceCell, RefCell};

use atomos_desktop_kit::motion;
use glib::prelude::*;
use gtk::subclass::prelude::*;

use crate::stopwatch_item::StopwatchItem;

/// The stopwatch row's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::StopwatchRow)]
#[template(file = "../../data/ui/stopwatch_row.ui")]
pub struct StopwatchRow {
    /// What the row shows, which carries its colour.
    #[template_child]
    pub(super) content: TemplateChild<gtk::Box>,
    /// The check that selects the stopwatch, shown while its face selects.
    #[template_child]
    pub(super) select_check: TemplateChild<gtk::CheckButton>,
    /// The swatch of the stopwatch's colour, shown where it has one.
    #[template_child]
    pub(super) swatch: TemplateChild<gtk::Box>,
    /// The title: the name, or "Stopwatch".
    #[template_child]
    pub(super) name_label: TemplateChild<gtk::Label>,
    /// The time counted.
    #[template_child]
    pub(super) time_label: TemplateChild<gtk::Label>,
    /// How many laps it took, shown where it took any.
    #[template_child]
    pub(super) laps_label: TemplateChild<gtk::Label>,
    /// Start or Pause.
    #[template_child]
    pub(super) start_stack: TemplateChild<gtk::Stack>,
    /// The button that deletes the stopwatch.
    #[template_child]
    pub(super) delete_button: TemplateChild<gtk::Button>,
    /// The frame callback that redraws the time while it runs and shows.
    pub(super) ticking: RefCell<Option<gtk::TickCallbackId>>,
    /// The stopwatch the row shows.
    #[property(get, set, construct_only)]
    pub(super) item: OnceCell<StopwatchItem>,
}

#[glib::object_subclass]
impl ObjectSubclass for StopwatchRow {
    const NAME: &'static str = "AtomosClocksStopwatchRow";
    type Type = super::StopwatchRow;
    type ParentType = gtk::ListBoxRow;

    fn class_init(class: &mut Self::Class) {
        StopwatchItem::ensure_type();
        class.bind_template();
        class.install_action("stopwatch-row.primary", None, |row, _, _| {
            row.item().primary();
        });
        class.install_action("stopwatch-row.lap", None, |row, _, _| row.item().lap());
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for StopwatchRow {
    fn constructed(&self) {
        self.parent_constructed();
        motion::instant(&self.start_stack);
        self.obj().bind();
    }
}

impl WidgetImpl for StopwatchRow {
    fn map(&self) {
        self.parent_map();
        self.obj().follow();
    }

    fn unmap(&self) {
        self.parent_unmap();
        self.obj().follow();
    }
}

impl ListBoxRowImpl for StopwatchRow {}
