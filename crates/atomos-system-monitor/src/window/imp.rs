// SPDX-License-Identifier: GPL-3.0-or-later

//! The window's subclass: its template's children, its properties, its
//! actions and what it keeps between readings.

use std::cell::{Cell, OnceCell, RefCell};

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_system_monitor_model::resources::Resources;
use atomos_system_monitor_model::sample::Sample;

use crate::file_systems_page::FileSystemsPage;
use crate::graph;
use crate::processes_page::ProcessesPage;
use crate::resources_page::ResourcesPage;
use crate::sampler::Sampler;

/// The window's subclass.
#[derive(Debug, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::Window)]
#[template(file = "../../data/ui/window.ui")]
pub struct Window {
    /// Where failures are said.
    #[template_child]
    pub(super) toasts: TemplateChild<adw::ToastOverlay>,
    /// The main menu's button.
    #[template_child]
    pub(super) menu_button: TemplateChild<gtk::MenuButton>,
    /// The search toggle.
    #[template_child]
    pub(super) search_button: TemplateChild<gtk::ToggleButton>,
    /// The pages.
    #[template_child]
    pub(super) stack: TemplateChild<adw::ViewStack>,
    /// The Resources page.
    #[template_child]
    pub(super) resources_page: TemplateChild<ResourcesPage>,
    /// The Processes page.
    #[template_child]
    pub(super) processes_page: TemplateChild<ProcessesPage>,
    /// The File Systems page.
    #[template_child]
    pub(super) file_systems_page: TemplateChild<FileSystemsPage>,
    /// The window's settings.
    #[property(get, set, construct_only)]
    pub(super) settings: OnceCell<gio::Settings>,
    /// The system's source, where one could be opened.
    pub(super) sampler: RefCell<Option<Sampler>>,
    /// The graphs' minute.
    pub(super) resources: RefCell<Resources>,
    /// The last sample, which the next is measured against.
    pub(super) previous: RefCell<Option<Sample>>,
    /// The sample the last table was made of, which the next table is
    /// measured against.
    pub(super) table_base: RefCell<Option<Sample>>,
    /// The readings made, which choose when a table and the file systems
    /// are read too.
    pub(super) readings: Cell<u64>,
    /// Whether a reading runs now.
    pub(super) reading: Cell<bool>,
    /// Whether a reading of the file systems runs now.
    pub(super) file_systems_reading: Cell<bool>,
    /// Whether a refresh was asked while a reading ran.
    pub(super) refresh_asked: Cell<bool>,
    /// Whether the system's failure to be read was said already.
    pub(super) failure_said: Cell<bool>,
    /// Whether the processes the list cannot hold were said already, since
    /// it last held them all.
    pub(super) omitted_said: Cell<bool>,
    /// The timer of the readings, while the window lives.
    pub(super) timer: RefCell<Option<glib::SourceId>>,
}

impl Default for Window {
    fn default() -> Self {
        Self {
            toasts: TemplateChild::default(),
            menu_button: TemplateChild::default(),
            search_button: TemplateChild::default(),
            stack: TemplateChild::default(),
            resources_page: TemplateChild::default(),
            processes_page: TemplateChild::default(),
            file_systems_page: TemplateChild::default(),
            settings: OnceCell::default(),
            sampler: RefCell::default(),
            resources: RefCell::new(Resources::new(graph::POINTS)),
            previous: RefCell::default(),
            table_base: RefCell::default(),
            readings: Cell::default(),
            reading: Cell::default(),
            file_systems_reading: Cell::default(),
            refresh_asked: Cell::default(),
            failure_said: Cell::default(),
            omitted_said: Cell::default(),
            timer: RefCell::default(),
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for Window {
    const NAME: &'static str = "AtomosSystemMonitorWindow";
    type Type = super::Window;
    type ParentType = adw::ApplicationWindow;

    fn class_init(class: &mut Self::Class) {
        atomos_desktop_kit::location::ViewOptions::ensure_type();
        ResourcesPage::ensure_type();
        ProcessesPage::ensure_type();
        FileSystemsPage::ensure_type();
        class.bind_template();
        class.bind_template_callbacks();
        class.install_action("win.search", None, |window, _, _| window.search());
        class.install_action("win.refresh", None, |window, _, _| window.refresh());
        class.install_action(
            "win.send-signal",
            Some(glib::VariantTy::STRING),
            |window, _, word| {
                word.and_then(glib::Variant::str)
                    .iter()
                    .for_each(|word| window.send_signal(word));
            },
        );
        class.install_action(
            "win.show-page",
            Some(glib::VariantTy::STRING),
            |window, _, name| {
                name.and_then(glib::Variant::str)
                    .iter()
                    .for_each(|name| window.show_page(name));
            },
        );
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[gtk::template_callbacks]
impl Window {
    /// Whether `name` is the Processes page's, which alone is searched.
    #[template_callback(function)]
    fn is_processes(name: Option<&str>) -> bool {
        name == Some("processes")
    }
}

#[glib::derived_properties]
impl ObjectImpl for Window {
    fn constructed(&self) {
        self.parent_constructed();
        self.obj().build();
    }

    /// Stops the readings before the window goes, and lets go of the
    /// settings' action, which would outlive it.
    fn dispose(&self) {
        if let Some(timer) = self.timer.take() {
            timer.remove();
        }
        self.obj()
            .remove_action(crate::settings::keys::SHOW_WHOSE_PROCESSES);
    }
}

impl WidgetImpl for Window {}

impl WindowImpl for Window {}

impl ApplicationWindowImpl for Window {}

impl AdwApplicationWindowImpl for Window {}
