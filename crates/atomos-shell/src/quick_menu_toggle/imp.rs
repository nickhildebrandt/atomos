// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The menu toggle's subclass.

use std::cell::RefCell;

use glib::prelude::*;
use glib::subclass::prelude::*;
use gtk::prelude::*;
use gtk::subclass::prelude::*;

/// The menu toggle's subclass.
#[derive(Debug, glib::Properties)]
#[properties(wrapper_type = super::QuickMenuToggle)]
pub struct QuickMenuToggle {
    /// The toggle's icon.
    #[property(get, set = Self::set_icon_name)]
    pub(super) icon_name: RefCell<String>,
    /// What the toggle is called, for a screen reader.
    #[property(get, set = Self::set_title)]
    pub(super) title: RefCell<String>,
    /// The action the toggle runs; none where it opens the menu itself.
    #[property(get, construct_only)]
    pub(super) toggle_action: RefCell<Option<String>>,
    /// What the arrow is called, for a screen reader
    /// (`menu-button-accessible-name`).
    #[property(get, set = Self::set_menu_button_accessible_name)]
    pub(super) menu_button_accessible_name: RefCell<String>,
    /// The toggle.
    pub(super) toggle: gtk::ToggleButton,
    /// The arrow that opens the menu, beside a toggle that runs an action.
    pub(super) arrow: gtk::ToggleButton,
}

impl Default for QuickMenuToggle {
    fn default() -> Self {
        Self {
            icon_name: RefCell::default(),
            title: RefCell::default(),
            toggle_action: RefCell::default(),
            menu_button_accessible_name: RefCell::default(),
            toggle: gtk::ToggleButton::new(),
            arrow: gtk::ToggleButton::builder()
                .icon_name("go-next-symbolic")
                .css_classes(["icon-button", "quick-toggle-menu-button"])
                .build(),
        }
    }
}

impl QuickMenuToggle {
    /// The toggle's icon is `name`.
    fn set_icon_name(&self, name: String) {
        self.toggle.set_icon_name(&name);
        self.icon_name.replace(name);
    }

    /// The toggle is called `title`.
    fn set_title(&self, title: String) {
        self.toggle
            .update_property(&[gtk::accessible::Property::Label(&title)]);
        self.title.replace(title);
    }

    /// The arrow is called `name`.
    fn set_menu_button_accessible_name(&self, name: String) {
        self.arrow
            .update_property(&[gtk::accessible::Property::Label(&name)]);
        self.menu_button_accessible_name.replace(name);
    }
}

#[glib::object_subclass]
impl ObjectSubclass for QuickMenuToggle {
    const NAME: &'static str = "AtomosShellQuickMenuToggle";
    type Type = super::QuickMenuToggle;
    type ParentType = gtk::Box;
}

#[glib::derived_properties]
impl ObjectImpl for QuickMenuToggle {
    fn constructed(&self) {
        self.parent_constructed();
        let obj = self.obj();
        obj.add_css_class("quick-menu-toggle");
        obj.append(&self.toggle);
        obj.append(&self.arrow);
        if let Some(action) = obj.toggle_action() {
            // A setting of its own: the toggle runs it, the arrow opens the
            // menu (`QuickMenuToggle`).
            self.toggle.set_action_name(Some(&action));
            self.toggle.set_hexpand(true);
            self.toggle.add_css_class("quick-toggle");
        } else {
            // An item that only opens its menu (`ShutdownItem`).
            self.arrow.set_visible(false);
            self.toggle.add_css_class("icon-button");
        }
    }
}

impl WidgetImpl for QuickMenuToggle {}

impl BoxImpl for QuickMenuToggle {}
