// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/math-converter.vala`; ported to Rust, without the
//! currencies.
//!
//! The converter's subclass.

use std::cell::{Cell, OnceCell, RefCell};
use std::collections::BTreeMap;

use atomos_calculator_model::number::{DEFAULT_PRECISION, Number};
use atomos_calculator_model::units::Category;
use gtk::prelude::*;
use gtk::subclass::prelude::*;

use super::Side;
use crate::equation::Equation;
use crate::unit_item::UnitItem;

/// The converter's subclass.
#[derive(gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::Converter)]
#[template(file = "../../data/ui/converter.ui")]
pub struct Converter {
    /// The categories.
    #[template_child]
    pub(super) category_combo: TemplateChild<gtk::DropDown>,
    /// The value converted.
    #[template_child]
    pub(super) from_entry: TemplateChild<gtk::TextView>,
    /// The host of its context menu, whose focus is the entry's.
    #[template_child]
    pub(super) from_host: TemplateChild<gtk::Box>,
    /// Its unit.
    #[template_child]
    pub(super) from_combo: TemplateChild<gtk::DropDown>,
    /// The value converted to.
    #[template_child]
    pub(super) to_entry: TemplateChild<gtk::TextView>,
    /// The host of its context menu, whose focus is the entry's.
    #[template_child]
    pub(super) to_host: TemplateChild<gtk::Box>,
    /// Its unit.
    #[template_child]
    pub(super) to_combo: TemplateChild<gtk::DropDown>,
    /// The entries' context menu.
    #[template_child]
    pub(super) context_menu_model: TemplateChild<gio::MenuModel>,
    /// The converter's status line, which says its failures.
    #[template_child]
    pub(super) status: TemplateChild<gtk::Label>,
    /// The equation whose format and radix the converter writes with.
    pub(super) equation: OnceCell<Equation>,
    /// The categories, in the category list's order.
    pub(super) categories: RefCell<Vec<&'static Category>>,
    /// The category's identifier.
    #[property(get)]
    pub(super) category: RefCell<String>,
    /// The unit of the entry being edited, the first where neither is.
    #[property(get)]
    pub(super) focus_unit: RefCell<String>,
    /// The value converted.
    pub(super) from_number: RefCell<Number>,
    /// The value converted to.
    pub(super) to_number: RefCell<Number>,
    /// The entry being edited: the one the focus is in, if either.
    pub(super) focused: Cell<Option<Side>>,
    /// The entry whose context menu was opened last, which its copy and
    /// paste act on.
    pub(super) menu: Cell<Side>,
    /// The unit converted from, by category.
    pub(super) source_units: RefCell<BTreeMap<String, String>>,
    /// The unit converted to, by category.
    pub(super) target_units: RefCell<BTreeMap<String, String>>,
    /// Whether the converter writes an entry or a list itself, so that their
    /// signals do not convert back.
    pub(super) holding: Cell<bool>,
}

impl Default for Converter {
    /// No category yet, and both values zero at the default precision until
    /// the converter is attached to an equation.
    fn default() -> Self {
        Self {
            category_combo: TemplateChild::default(),
            from_entry: TemplateChild::default(),
            from_host: TemplateChild::default(),
            from_combo: TemplateChild::default(),
            to_entry: TemplateChild::default(),
            to_host: TemplateChild::default(),
            to_combo: TemplateChild::default(),
            context_menu_model: TemplateChild::default(),
            status: TemplateChild::default(),
            equation: OnceCell::new(),
            categories: RefCell::default(),
            category: RefCell::default(),
            focus_unit: RefCell::default(),
            from_number: RefCell::new(Number::integer(DEFAULT_PRECISION, 0)),
            to_number: RefCell::new(Number::integer(DEFAULT_PRECISION, 0)),
            focused: Cell::new(None),
            menu: Cell::new(Side::From),
            source_units: RefCell::default(),
            target_units: RefCell::default(),
            holding: Cell::new(false),
        }
    }
}

impl std::fmt::Debug for Converter {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Converter")
            .field("category", &self.category)
            .finish_non_exhaustive()
    }
}

#[glib::object_subclass]
impl ObjectSubclass for Converter {
    const NAME: &'static str = "AtomosCalculatorConverter";
    type Type = super::Converter;
    type ParentType = gtk::Box;

    fn class_init(class: &mut Self::Class) {
        UnitItem::ensure_type();
        crate::gap::Gap::ensure_type();
        class.bind_template();
        class.bind_template_instance_callbacks();
        class.set_css_name("mathconverter");
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for Converter {
    fn signals() -> &'static [glib::subclass::Signal] {
        static SIGNALS: std::sync::OnceLock<Vec<glib::subclass::Signal>> =
            std::sync::OnceLock::new();
        // A change of category, of a unit, or of the entry edited.
        SIGNALS.get_or_init(|| vec![glib::subclass::Signal::builder("changed").build()])
    }

    fn constructed(&self) {
        self.parent_constructed();
        // A failure belongs to the view that caused it: leaving the
        // Conversion view, which hides the converter, ends it.
        self.obj().connect_visible_notify(|converter| {
            if !converter.is_visible() {
                converter.say(None);
            }
        });
    }
}

impl WidgetImpl for Converter {}

impl BoxImpl for Converter {}
