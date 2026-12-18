// SPDX-License-Identifier: GPL-3.0-or-later

//! The theme selector's subclass.

use std::cell::RefCell;

use gtk::prelude::*;
use gtk::subclass::prelude::*;

/// The theme selector's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::ThemeSelector)]
#[template(file = "../../data/ui/theme_selector.ui")]
pub struct ThemeSelector {
    /// The action the buttons activate with `follow`, `light` or `dark`.
    #[property(get, set = Self::set_action_name, construct, default = super::ACTION)]
    pub(super) action_name: RefCell<String>,
    /// The handlers on libadwaita's style manager, undone on dispose.
    pub(super) handlers: RefCell<Vec<glib::SignalHandlerId>>,
    /// The button that follows the system's style.
    #[template_child]
    pub(super) follow: TemplateChild<gtk::CheckButton>,
    /// The button of the light style.
    #[template_child]
    pub(super) light: TemplateChild<gtk::CheckButton>,
    /// The button of the dark style.
    #[template_child]
    pub(super) dark: TemplateChild<gtk::CheckButton>,
}

#[glib::object_subclass]
impl ObjectSubclass for ThemeSelector {
    const NAME: &'static str = "AtomosTextEditorThemeSelector";
    type Type = super::ThemeSelector;
    type ParentType = gtk::Box;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
        class.set_css_name("themeselector");
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for ThemeSelector {
    fn constructed(&self) {
        self.parent_constructed();
        self.obj().follow_style_manager();
    }

    fn dispose(&self) {
        let manager = adw::StyleManager::default();
        for handler in self.handlers.take() {
            manager.disconnect(handler);
        }
    }
}

impl WidgetImpl for ThemeSelector {}

impl BoxImpl for ThemeSelector {}

impl ThemeSelector {
    /// Points the three buttons at `action_name`.
    fn set_action_name(&self, action_name: String) {
        for button in [&*self.follow, &*self.light, &*self.dark] {
            button.set_action_name(Some(&action_name));
        }
        if *self.action_name.borrow() != action_name {
            self.action_name.replace(action_name);
            self.obj().notify_action_name();
        }
    }
}
