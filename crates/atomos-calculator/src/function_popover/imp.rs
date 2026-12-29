// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/math-function-popover.vala`; ported to Rust, its list a
//! model of the workspace's names.
//!
//! The functions popover's subclass.

#![expect(
    clippy::disallowed_types,
    reason = "the template's stack, held by its widget's struct and given its kind by atomos_desktop_kit::motion as the widget is constructed (rulebook R20.8); the module's, since gtk4-macros' CompositeTemplate names each child's type again in an impl of its own"
)]

use std::cell::OnceCell;

use gtk::prelude::*;
use gtk::subclass::prelude::*;

use crate::equation::Equation;

/// The functions popover's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::FunctionPopover)]
#[template(file = "../../data/ui/function_popover.ui")]
pub struct FunctionPopover {
    /// The list of kinds, and a page per kind.
    #[template_child]
    pub(super) stack: TemplateChild<gtk::Stack>,
    /// The kinds of built-in functions.
    #[template_child]
    pub(super) built_in_list: TemplateChild<gtk::ListBox>,
    /// The line between the kinds and the person's functions.
    #[template_child]
    pub(super) separator: TemplateChild<gtk::Separator>,
    /// The person's functions.
    #[template_child]
    pub(super) custom_list: TemplateChild<gtk::ListBox>,
    /// A new function's name.
    #[template_child]
    pub(super) name_entry: TemplateChild<gtk::Entry>,
    /// A new function's number of arguments.
    #[template_child]
    pub(super) add_arguments_button: TemplateChild<gtk::SpinButton>,
    /// What is wrong with the name.
    #[template_child]
    pub(super) error_label: TemplateChild<gtk::Label>,
    /// The revealer that shows what is wrong.
    #[template_child(id = "error_revealer")]
    pub(super) revealer: TemplateChild<gtk::Revealer>,
    /// The equation the popover inserts into.
    #[property(get, set, construct_only)]
    pub(super) equation: OnceCell<Equation>,
    /// The person's functions, by name.
    #[template_child]
    pub(super) functions: TemplateChild<gio::ListStore>,
}

#[glib::object_subclass]
impl ObjectSubclass for FunctionPopover {
    const NAME: &'static str = "AtomosCalculatorFunctionPopover";
    type Type = super::FunctionPopover;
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
impl ObjectImpl for FunctionPopover {
    fn constructed(&self) {
        self.parent_constructed();
        // A list's page and the pages it opens are steps forward and
        // back inside the popover: they slide.
        atomos_desktop_kit::motion::steps(&self.stack);
    }
}

impl WidgetImpl for FunctionPopover {}

impl PopoverImpl for FunctionPopover {}
