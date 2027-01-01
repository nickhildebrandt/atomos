// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `console`: `src/kgx-window.c`, `src/kgx-pages.c`, `src/kgx-close-dialog.c`; ported to
//! Rust, the tabs the window's own tab view.
//!
//! The window's subclass: its template's widgets and what it follows of
//! its selected tab.

use std::cell::{Cell, OnceCell, RefCell};

use adw::subclass::prelude::*;
use gtk::prelude::*;

use crate::tab::Tab;

/// The window's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::Window)]
#[template(file = "../../data/ui/window.ui")]
pub struct Window {
    /// The tab overview, the window's content.
    #[template_child]
    pub(super) tab_overview: TemplateChild<adw::TabOverview>,
    /// The bars and the tabs.
    #[template_child]
    pub(super) toolbar: TemplateChild<adw::ToolbarView>,
    /// The search's button.
    #[template_child]
    pub(super) find_button: TemplateChild<gtk::ToggleButton>,
    /// The title and the directory.
    #[template_child]
    pub(super) heading: TemplateChild<adw::WindowTitle>,
    /// The primary menu's popover, which holds the zoom's row.
    #[template_child]
    pub(super) primary_popover: TemplateChild<gtk::PopoverMenu>,
    /// The zoom's row of the primary menu.
    #[template_child]
    pub(super) zoom_row: TemplateChild<gtk::Box>,
    /// The zoom's level, which resets it.
    #[template_child]
    pub(super) zoom_level: TemplateChild<gtk::Button>,
    /// The tabs.
    #[template_child]
    pub(super) tab_view: TemplateChild<adw::TabView>,
    /// The settings.
    #[property(get, set, construct_only)]
    pub(super) settings: OnceCell<gio::Settings>,
    /// The system bus the person's manager is anchored on, which its
    /// tabs' service is checked by ([`crate::host::owner`]).
    pub(super) system_bus: RefCell<String>,
    /// The page the tab menu was opened for.
    pub(super) menu_page: RefCell<Option<adw::TabPage>>,
    /// Whether closing was confirmed, or needs no confirmation.
    pub(super) closing: Cell<bool>,
    /// What the window follows of its selected tab: the bindings, and the
    /// handlers on the tab.
    pub(super) following: RefCell<Vec<glib::Binding>>,
    /// The handlers on the selected tab, which is held until the next
    /// tab is followed and they are disconnected.
    pub(super) handlers: RefCell<Vec<(Tab, glib::SignalHandlerId)>>,
}

#[glib::object_subclass]
impl ObjectSubclass for Window {
    const NAME: &'static str = "AtomosConsoleWindow";
    type Type = super::Window;
    type ParentType = adw::ApplicationWindow;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
        class.bind_template_instance_callbacks();
        super::actions(class);
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for Window {
    fn constructed(&self) {
        self.parent_constructed();
        self.obj().setup();
    }
}

impl WidgetImpl for Window {}

impl WindowImpl for Window {
    /// Closes at once where no command runs; else asks first.
    fn close_request(&self) -> glib::Propagation {
        if self.closing.get() {
            return self.parent_close_request();
        }
        self.obj().confirm_close();
        glib::Propagation::Stop
    }
}

impl ApplicationWindowImpl for Window {}

impl AdwApplicationWindowImpl for Window {}
