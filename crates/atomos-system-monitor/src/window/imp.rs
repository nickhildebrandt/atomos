// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-system-monitor`: `src/interface.cpp`; ported to Rust as a GTK 4 subclass.
//!
//! The window's subclass: its template's children, its properties, its
//! actions and what it keeps between readings.

#![expect(
    clippy::disallowed_types,
    reason = "the template's stack, held by its widget's struct and given its kind by atomos_desktop_kit::motion as the widget is constructed (rulebook R20.8); the module's, since gtk4-macros' CompositeTemplate names each child's type again in an impl of its own"
)]

use std::cell::{Cell, OnceCell, RefCell};

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_system_monitor_model::resources::Resources;
use atomos_system_monitor_model::sample::Sample;
use atomos_system_monitor_model::smooth;

use super::Schedule;
use crate::columns::Kept;
use crate::file_systems_page::FileSystemsPage;
use crate::graph;
use crate::process_listing::Listing;
use crate::process_properties::ProcessProperties;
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
    /// The Processes page's view options.
    #[template_child]
    pub(super) view_menu: TemplateChild<gio::Menu>,
    /// The File Systems page's view options.
    #[template_child]
    pub(super) file_systems_menu: TemplateChild<gio::Menu>,
    /// The pages, crossfading as the switcher's choice changes.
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
    /// Whether a reading runs now.
    pub(super) reading: Cell<bool>,
    /// Whether a reading was asked while one ran.
    pub(super) asked: Cell<bool>,
    /// Whether a reading asked while one ran asked for the table.
    pub(super) table_asked: Cell<bool>,
    /// Whether a reading of the file systems runs now.
    pub(super) file_systems_reading: Cell<bool>,
    /// How many sends of signals run now: sent, and their refusals not yet
    /// said.
    pub(super) sending: Cell<u32>,
    /// Whether the system's failure to be read was said already.
    pub(super) failure_said: Cell<bool>,
    /// Whether the processes the list cannot hold were said already, since
    /// it last held them all.
    pub(super) omitted_said: Cell<bool>,
    /// Whether the page shown next came from the command line, and is not
    /// kept.
    pub(super) page_unsaved: Cell<bool>,
    /// The table's interval, as the smooth refresh adjusts it.
    pub(super) smooth: RefCell<smooth::Refresh>,
    /// The readings' timers, while the window lives and is not suspended.
    pub(super) timers: RefCell<Vec<(Schedule, glib::SourceId)>>,
    /// Whether the compositor said the window is suspended.
    pub(super) suspended: Cell<bool>,
    /// Whether the readings were started and wait for the window's return
    /// from its suspension.
    pub(super) paused: Cell<bool>,
    /// The two tables' columns, kept.
    pub(super) kept: RefCell<Vec<Kept>>,
    /// The process properties dialog shown, which each table updates.
    pub(super) properties: glib::WeakRef<ProcessProperties>,
}

impl Default for Window {
    fn default() -> Self {
        Self {
            toasts: TemplateChild::default(),
            menu_button: TemplateChild::default(),
            search_button: TemplateChild::default(),
            view_menu: TemplateChild::default(),
            file_systems_menu: TemplateChild::default(),
            stack: TemplateChild::default(),
            resources_page: TemplateChild::default(),
            processes_page: TemplateChild::default(),
            file_systems_page: TemplateChild::default(),
            settings: OnceCell::default(),
            sampler: RefCell::default(),
            resources: RefCell::new(Resources::new(graph::POINTS)),
            previous: RefCell::default(),
            table_base: RefCell::default(),
            reading: Cell::default(),
            asked: Cell::default(),
            table_asked: Cell::default(),
            file_systems_reading: Cell::default(),
            sending: Cell::default(),
            failure_said: Cell::default(),
            omitted_said: Cell::default(),
            page_unsaved: Cell::default(),
            smooth: RefCell::new(smooth::Refresh::new(3000)),
            timers: RefCell::default(),
            suspended: Cell::default(),
            paused: Cell::default(),
            kept: RefCell::default(),
            properties: glib::WeakRef::new(),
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
        class.install_action("win.process-properties", None, |window, _, _| {
            window.process_properties();
        });
        class.install_action("win.memory-maps", None, |window, _, _| {
            window.listed(Listing::MemoryMaps);
        });
        class.install_action("win.open-files", None, |window, _, _| {
            window.listed(Listing::OpenFiles);
        });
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

    /// Whether `name` is the Resources page's, which has view options of its
    /// own: how its graphs are drawn.
    #[template_callback(function)]
    fn is_resources(name: Option<&str>) -> bool {
        name == Some("resources")
    }

    /// Whether `name` is the File Systems page's, which has view options of
    /// its own.
    #[template_callback(function)]
    fn is_file_systems(name: Option<&str>) -> bool {
        name == Some("disks")
    }
}

#[glib::derived_properties]
impl ObjectImpl for Window {
    fn constructed(&self) {
        self.parent_constructed();
        atomos_desktop_kit::motion::content(&self.stack);
        self.obj().build();
    }

    /// Stops the readings before the window goes, and lets go of the
    /// settings' actions, which would outlive it.
    fn dispose(&self) {
        for (_, timer) in self.timers.take() {
            timer.remove();
        }
        for key in [
            crate::settings::keys::SHOW_WHOSE_PROCESSES,
            crate::settings::keys::SHOW_DEPENDENCIES,
            crate::settings::keys::SHOW_ALL_FS,
            crate::settings::keys::CPU_SMOOTH_GRAPH,
            crate::settings::keys::CPU_STACKED_AREA_CHART,
            crate::settings::keys::LOGARITHMIC_SCALE,
        ] {
            self.obj().remove_action(key);
        }
    }
}

impl WidgetImpl for Window {}

impl WindowImpl for Window {
    /// Keeps the tables' columns' widths as the window closes (a departure
    /// from R8.3, the port record's section 5).
    fn close_request(&self) -> glib::Propagation {
        self.obj().remember_widths();
        self.parent_close_request()
    }
}

impl ApplicationWindowImpl for Window {}

impl AdwApplicationWindowImpl for Window {}
