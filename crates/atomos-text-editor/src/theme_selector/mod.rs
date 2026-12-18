// SPDX-License-Identifier: GPL-3.0-or-later

//! The theme selector at the head of the main menu: three round buttons,
//! the system's style, light and dark (GNOME Text Editor 51.0's
//! `EditorThemeSelector`, `src/editor-theme-selector.c`).
//!
//! The buttons are radio buttons of one stateful action, the settings'
//! `style-variant`, so that the one checked is the setting's value and a
//! press writes it. The system's style is offered only where the system
//! tells one; the selector is marked `dark` while libadwaita draws dark,
//! for the stylesheet.

mod imp;

use gtk::prelude::*;
use gtk::subclass::prelude::*;

/// The action the buttons activate by default: the application's action of
/// the `style-variant` setting.
pub const ACTION: &str = "app.style-variant";

glib::wrapper! {
    /// The theme selector.
    pub struct ThemeSelector(ObjectSubclass<imp::ThemeSelector>)
        @extends gtk::Box, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::Orientable;
}

impl ThemeSelector {
    /// Shows the system's button where the system has a style, and marks
    /// the selector dark while libadwaita draws dark, now and as either
    /// changes.
    fn follow_style_manager(&self) {
        let manager = adw::StyleManager::default();
        self.system_changed(&manager);
        self.dark_changed(&manager);
        // The style manager outlives every widget: its handlers hold the
        // selector weakly and are undone when the selector goes.
        let handlers = vec![
            manager.connect_system_supports_color_schemes_notify(glib::clone!(
                #[weak(rename_to = selector)]
                self,
                move |manager| selector.system_changed(manager)
            )),
            manager.connect_dark_notify(glib::clone!(
                #[weak(rename_to = selector)]
                self,
                move |manager| selector.dark_changed(manager)
            )),
        ];
        self.imp().handlers.replace(handlers);
    }

    /// Shows the system's button where the system tells a style.
    fn system_changed(&self, manager: &adw::StyleManager) {
        self.imp()
            .follow
            .set_visible(manager.system_supports_color_schemes());
    }

    /// Marks the selector dark while libadwaita draws dark: one style class
    /// among those the selector keeps (R4.5).
    fn dark_changed(&self, manager: &adw::StyleManager) {
        if manager.is_dark() {
            self.add_css_class("dark");
        } else {
            self.remove_css_class("dark");
        }
    }
}
