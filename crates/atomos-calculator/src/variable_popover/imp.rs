// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/math-variable-popover.vala`; ported to Rust, its list a
//! model of the workspace's names.
//!
//! The variables popover's subclass.

#![expect(
    clippy::disallowed_types,
    reason = "the template's stack, held by its widget's struct and given its kind by atomos_desktop_kit::motion as the widget is constructed (rulebook R20.8); the module's, since gtk4-macros' CompositeTemplate names each child's type again in an impl of its own"
)]

use std::cell::OnceCell;

use gtk::prelude::*;
use gtk::subclass::prelude::*;

use crate::equation::Equation;

/// The variables popover's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::VariablePopover)]
#[template(file = "../../data/ui/variable_popover.ui")]
pub struct VariablePopover {
    /// The lists, and a page per field of constants.
    #[template_child]
    pub(super) stack: TemplateChild<gtk::Stack>,
    /// The variables.
    #[template_child]
    pub(super) variable_list: TemplateChild<gtk::ListBox>,
    /// The fields of constants.
    #[template_child]
    pub(super) constant_list: TemplateChild<gtk::ListBox>,
    /// A new variable's name.
    #[template_child]
    pub(super) name_entry: TemplateChild<gtk::Entry>,
    /// What is wrong with the name.
    #[template_child]
    pub(super) error_label: TemplateChild<gtk::Label>,
    /// The revealer that shows what is wrong.
    #[template_child(id = "error_revealer")]
    pub(super) revealer: TemplateChild<gtk::Revealer>,
    /// The equation the popover inserts into.
    #[property(get, set, construct_only)]
    pub(super) equation: OnceCell<Equation>,
    /// The answer, the random number and the person's variables, by row.
    #[template_child]
    pub(super) variables: TemplateChild<gio::ListStore>,
}

#[glib::object_subclass]
impl ObjectSubclass for VariablePopover {
    const NAME: &'static str = "AtomosCalculatorVariablePopover";
    type Type = super::VariablePopover;
    type ParentType = gtk::Popover;

    fn class_init(class: &mut Self::Class) {
        crate::name_item::NameItem::ensure_type();
        class.bind_template();
        class.bind_template_instance_callbacks();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for VariablePopover {
    fn constructed(&self) {
        self.parent_constructed();
        // A list's page and the pages it opens are steps forward and
        // back inside the popover: they slide.
        atomos_desktop_kit::motion::steps(&self.stack);
    }
}

impl WidgetImpl for VariablePopover {}

impl PopoverImpl for VariablePopover {}
