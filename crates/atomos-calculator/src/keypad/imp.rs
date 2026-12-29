// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/ui/buttons-basic.blp`, `src/ui/buttons-advanced.blp`,
//! `src/ui/buttons-financial.blp`; ported to Rust, one widget for the three panels that show
//! the grid.
//!
//! The keypad's subclass.

use gtk::subclass::prelude::*;

/// The keypad's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate)]
#[template(file = "../../data/ui/keypad.ui")]
pub struct Keypad {
    /// The radix key, labelled with the language's radix.
    #[template_child(id = "calc_numeric_point_button")]
    pub(super) numeric_point: TemplateChild<gtk::Button>,
    /// The variables key.
    #[template_child(id = "calc_memory_button")]
    pub(super) memory: TemplateChild<gtk::MenuButton>,
    /// The functions key.
    #[template_child(id = "calc_function_button")]
    pub(super) function: TemplateChild<gtk::MenuButton>,
}

#[glib::object_subclass]
impl ObjectSubclass for Keypad {
    const NAME: &'static str = "AtomosCalculatorKeypad";
    type Type = super::Keypad;
    type ParentType = gtk::Grid;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

impl ObjectImpl for Keypad {}

impl WidgetImpl for Keypad {}

impl GridImpl for Keypad {}
