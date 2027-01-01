// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-control-center`: `shell/cc-window.c`; ported to Rust as a gtk-rs subclass.
//!
//! The window's subclass: its template's children, its properties, its
//! pages and its actions (upstream's `CcWindow`, `shell/cc-window.c`).

#![expect(
    clippy::disallowed_types,
    reason = "the template's stack, held by its widget's struct and given its kind by atomos_desktop_kit::motion as the widget is constructed (rulebook R20.8); the module's, since gtk4-macros' CompositeTemplate names each child's type again in an impl of its own"
)]

use std::cell::{Cell, OnceCell, RefCell};
use std::collections::BTreeMap;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_desktop_kit::sidebar::Sidebar;
use atomos_system_settings_model::panel::Panel;
use atomos_system_settings_model::power;

use crate::page::Page;
use crate::settings::keys;
use crate::sources::Sources;

/// The window's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::Window)]
#[template(file = "../../data/ui/window.ui")]
pub struct Window {
    /// Where a refused change is said.
    #[template_child]
    pub(super) toasts: TemplateChild<adw::ToastOverlay>,
    /// The sidebar and the page beside it.
    #[template_child]
    pub(super) split_view: TemplateChild<adw::NavigationSplitView>,
    /// The search toggle.
    #[template_child]
    pub(super) search_button: TemplateChild<gtk::ToggleButton>,
    /// The search bar.
    #[template_child]
    pub(super) search_bar: TemplateChild<gtk::SearchBar>,
    /// What is searched.
    #[template_child]
    pub(super) search_entry: TemplateChild<gtk::SearchEntry>,
    /// The panels.
    #[template_child]
    pub(super) sidebar: TemplateChild<Sidebar>,
    /// The panels of the sidebar, each a navigation view named by its
    /// panel's word, made as the panel is first shown: crossfading from one
    /// to another, each sliding its subpages over its page.
    #[template_child]
    pub(super) panels: TemplateChild<adw::ViewStack>,
    /// The power profile in force, as the power service last said it; a
    /// person's choice is asked of the service.
    #[property(get, set = Self::set_power_profile, explicit_notify)]
    pub(super) power_profile: RefCell<String>,
    /// Whether the power profile is being set from the service's word,
    /// and so is not asked of it again.
    pub(super) following: Cell<bool>,
    /// Where the services are.
    pub(super) sources: OnceCell<Sources>,
    /// The window's settings.
    #[property(get, set, construct_only)]
    pub(super) settings: OnceCell<gio::Settings>,
    /// The desktop's interface settings, whose clock format the Date &
    /// Time page chooses.
    #[property(get, set, construct_only)]
    pub(super) interface: OnceCell<gio::Settings>,
    /// The power profile the power service last said is in force, which a
    /// refused choice goes back to.
    pub(super) in_force: RefCell<String>,
    /// The pages made so far, each when its panel was first shown.
    pub(super) pages: RefCell<BTreeMap<Panel, Page>>,
    /// The panel shown.
    pub(super) shown: Cell<Option<Panel>>,
    /// Whether the window, opened at the first panel, still goes on to the
    /// next where a page does not show the machine: until one does, or a
    /// person shows a panel.
    pub(super) defaulting: Cell<bool>,
}

impl Window {
    /// Sets the power profile; told only where it changes.
    fn set_power_profile(&self, profile: String) {
        if *self.power_profile.borrow() != profile {
            self.power_profile.replace(profile);
            self.obj().notify_power_profile();
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for Window {
    const NAME: &'static str = "AtomosSystemSettingsWindow";
    type Type = super::Window;
    type ParentType = adw::ApplicationWindow;

    fn class_init(class: &mut Self::Class) {
        Sidebar::ensure_type();
        class.bind_template();
        class.install_property_action(power::PROFILE_ACTION, "power-profile");
        class.install_action(
            "win.show-panel",
            Some(glib::VariantTy::STRING),
            |window, _, target| {
                if let Some(panel) = target.and_then(glib::Variant::str).and_then(Panel::named) {
                    window.show_panel(panel);
                }
            },
        );
        class.install_action("win.search", None, |window, _, _| window.search_toggled());
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for Window {
    fn constructed(&self) {
        self.parent_constructed();
        atomos_desktop_kit::motion::content(&self.panels);
    }

    /// Stops the pages, so that no stream of a service outlives the
    /// window, and takes the clock format's action out of the window's
    /// group. GTK's application window forwards its group's signals to
    /// itself without a reference, and its group can outlive it; a
    /// settings action left in it would, at the next change of the
    /// desktop's clock format, be forwarded to the window that is gone --
    /// as the Archive Manager's window removes its own; one helper of the
    /// kit's is to do it for every app (roadmap M22.125).
    fn dispose(&self) {
        for page in std::mem::take(&mut *self.pages.borrow_mut()).into_values() {
            page.stop();
        }
        self.obj().remove_action(keys::CLOCK_FORMAT);
    }
}
impl WidgetImpl for Window {}
impl WindowImpl for Window {}
impl ApplicationWindowImpl for Window {}
impl AdwApplicationWindowImpl for Window {}
