// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-system-monitor`: `src/procproperties.cpp`; ported to Rust as a GTK 4
//! subclass.
//!
//! The process properties dialog's subclass: its template's children and
//! the process it shows.

use std::cell::{Cell, OnceCell, RefCell};

use adw::subclass::prelude::*;
use atomos_system_monitor_model::processes::Process as Value;

use crate::messages::Units;
use crate::sampler::Sampler;

/// The process properties dialog's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate)]
#[template(file = "../../data/ui/process_properties.ui")]
pub struct ProcessProperties {
    /// What is said when the process has ended or cannot be read.
    #[template_child]
    pub(super) banner: TemplateChild<adw::Banner>,
    /// Its ID.
    #[template_child]
    pub(super) pid_label: TemplateChild<gtk::Label>,
    /// Its user.
    #[template_child]
    pub(super) user_label: TemplateChild<gtk::Label>,
    /// When it started.
    #[template_child]
    pub(super) started_label: TemplateChild<gtk::Label>,
    /// Its priority.
    #[template_child]
    pub(super) priority_label: TemplateChild<gtk::Label>,
    /// Its state.
    #[template_child]
    pub(super) status_label: TemplateChild<gtk::Label>,
    /// Its share of the processors.
    #[template_child]
    pub(super) cpu_label: TemplateChild<gtk::Label>,
    /// Its memory.
    #[template_child]
    pub(super) memory_label: TemplateChild<gtk::Label>,
    /// Its processor time.
    #[template_child]
    pub(super) cpu_time_label: TemplateChild<gtk::Label>,
    /// Its virtual memory.
    #[template_child]
    pub(super) virtual_memory_label: TemplateChild<gtk::Label>,
    /// Its resident memory.
    #[template_child]
    pub(super) resident_memory_label: TemplateChild<gtk::Label>,
    /// Its writable memory.
    #[template_child]
    pub(super) writable_memory_label: TemplateChild<gtk::Label>,
    /// Its shared memory.
    #[template_child]
    pub(super) shared_memory_label: TemplateChild<gtk::Label>,
    /// Its security context.
    #[template_child]
    pub(super) security_context_row: TemplateChild<adw::ActionRow>,
    /// Its command line.
    #[template_child]
    pub(super) command_line_row: TemplateChild<adw::ActionRow>,
    /// The kernel function it waits in.
    #[template_child]
    pub(super) waiting_channel_row: TemplateChild<adw::ActionRow>,
    /// Its control groups.
    #[template_child]
    pub(super) control_group_row: TemplateChild<adw::ActionRow>,
    /// Where its details are read.
    pub(super) sampler: OnceCell<Sampler>,
    /// The process, as the last table had it.
    pub(super) value: RefCell<Option<Value>>,
    /// How its sizes are written.
    pub(super) units: Cell<Units>,
    /// Whether its details are being read.
    pub(super) reading: Cell<bool>,
    /// Whether a table no longer had it: a process that ended stays ended,
    /// so details read before are no longer shown.
    pub(super) ended: Cell<bool>,
}

#[glib::object_subclass]
impl ObjectSubclass for ProcessProperties {
    const NAME: &'static str = "AtomosSystemMonitorProcessProperties";
    type Type = super::ProcessProperties;
    type ParentType = adw::Dialog;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

impl ObjectImpl for ProcessProperties {}

impl WidgetImpl for ProcessProperties {}

impl AdwDialogImpl for ProcessProperties {}
