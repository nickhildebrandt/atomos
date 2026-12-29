// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-system-monitor`: `src/load-graph.cpp`; ported to Rust as a GTK 4 subclass.
//!
//! The Resources page's subclass: its template's children and what it
//! keeps between readings.

use std::cell::{Cell, OnceCell, RefCell};

use adw::subclass::prelude::*;
use atomos_system_monitor_model::resources::Resources;
use gtk::prelude::*;

/// The Resources page's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate)]
#[template(file = "../../data/ui/resources_page.ui")]
pub struct ResourcesPage {
    /// The processors' graph.
    #[template_child]
    pub(super) cpu_graph: TemplateChild<crate::graph::Graph>,
    /// The processors' legend.
    #[template_child]
    pub(super) cpu_legend: TemplateChild<gtk::FlowBox>,
    /// The graph of memory and swap.
    #[template_child]
    pub(super) memory_graph: TemplateChild<crate::graph::Graph>,
    /// The memory's title.
    #[template_child]
    pub(super) memory_title: TemplateChild<gtk::Label>,
    /// Its colour.
    #[template_child]
    pub(super) memory_swatch: TemplateChild<gtk::ColorDialogButton>,
    /// The memory used.
    #[template_child]
    pub(super) memory_value: TemplateChild<gtk::Label>,
    /// The swap's title.
    #[template_child]
    pub(super) swap_title: TemplateChild<gtk::Label>,
    /// Its colour.
    #[template_child]
    pub(super) swap_swatch: TemplateChild<gtk::ColorDialogButton>,
    /// The swap used.
    #[template_child]
    pub(super) swap_value: TemplateChild<gtk::Label>,
    /// The network's graph.
    #[template_child]
    pub(super) network_graph: TemplateChild<crate::graph::Graph>,
    /// The title of what is received.
    #[template_child]
    pub(super) received_title: TemplateChild<gtk::Label>,
    /// Its colour.
    #[template_child]
    pub(super) received_swatch: TemplateChild<gtk::ColorDialogButton>,
    /// What is received a second.
    #[template_child]
    pub(super) received_value: TemplateChild<gtk::Label>,
    /// What was received since the machine started.
    #[template_child]
    pub(super) received_total: TemplateChild<gtk::Label>,
    /// The title of what is sent.
    #[template_child]
    pub(super) sent_title: TemplateChild<gtk::Label>,
    /// Its colour.
    #[template_child]
    pub(super) sent_swatch: TemplateChild<gtk::ColorDialogButton>,
    /// What is sent a second.
    #[template_child]
    pub(super) sent_value: TemplateChild<gtk::Label>,
    /// What was sent since the machine started.
    #[template_child]
    pub(super) sent_total: TemplateChild<gtk::Label>,
    /// The disks' graph.
    #[template_child]
    pub(super) disk_graph: TemplateChild<crate::graph::Graph>,
    /// The title of what is read.
    #[template_child]
    pub(super) read_title: TemplateChild<gtk::Label>,
    /// Its colour.
    #[template_child]
    pub(super) read_swatch: TemplateChild<gtk::ColorDialogButton>,
    /// What is read a second.
    #[template_child]
    pub(super) read_value: TemplateChild<gtk::Label>,
    /// What was read since the machine started.
    #[template_child]
    pub(super) read_total: TemplateChild<gtk::Label>,
    /// The title of what is written.
    #[template_child]
    pub(super) written_title: TemplateChild<gtk::Label>,
    /// Its colour.
    #[template_child]
    pub(super) written_swatch: TemplateChild<gtk::ColorDialogButton>,
    /// What is written a second.
    #[template_child]
    pub(super) written_value: TemplateChild<gtk::Label>,
    /// What was written since the machine started.
    #[template_child]
    pub(super) written_total: TemplateChild<gtk::Label>,
    /// The value labels of the processors' legend, one a processor.
    pub(super) cpu_values: RefCell<Vec<gtk::Label>>,
    /// The colour buttons of the processors' legend, one a processor.
    pub(super) cpu_buttons: RefCell<Vec<gtk::ColorDialogButton>>,
    /// Whether the processors' buttons are being given the settings'
    /// colours, which are not written back.
    pub(super) colouring: Cell<bool>,
    /// The settings the page follows, once bound.
    pub(super) settings: OnceCell<gio::Settings>,
    /// The resources last shown, drawn again when a unit, a scale or a
    /// colour changes.
    pub(super) last: RefCell<Option<Resources>>,
}

#[glib::object_subclass]
impl ObjectSubclass for ResourcesPage {
    const NAME: &'static str = "AtomosSystemMonitorResourcesPage";
    type Type = super::ResourcesPage;
    type ParentType = adw::Bin;

    fn class_init(class: &mut Self::Class) {
        crate::graph::Graph::ensure_type();
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

impl ObjectImpl for ResourcesPage {
    fn constructed(&self) {
        self.parent_constructed();
        self.obj().build();
    }
}

impl WidgetImpl for ResourcesPage {}

impl BinImpl for ResourcesPage {}
