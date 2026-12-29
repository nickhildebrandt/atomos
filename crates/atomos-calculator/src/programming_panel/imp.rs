// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/buttons-programming.vala`; ported to Rust, the bits computed
//! in the equation.
//!
//! The programming panel's subclass.

use std::cell::{OnceCell, RefCell};

use adw::prelude::*;
use adw::subclass::prelude::*;

use crate::equation::Equation;

/// The programming panel's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::ProgrammingPanel)]
#[template(file = "../../data/ui/programming_panel.ui")]
pub struct ProgrammingPanel {
    /// The narrow window's pages.
    #[template_child]
    pub(super) carousel: TemplateChild<adw::Carousel>,
    /// The carousel's dots.
    #[template_child]
    pub(super) carousel_dots: TemplateChild<adw::CarouselIndicatorDots>,
    /// The wide window's row of the grids.
    #[template_child]
    pub(super) math_box: TemplateChild<gtk::Box>,
    /// The digits and the operations.
    #[template_child]
    pub(super) basic: TemplateChild<gtk::Grid>,
    /// The functions.
    #[template_child]
    pub(super) advanced: TemplateChild<gtk::Grid>,
    /// The digits above nine.
    #[template_child]
    pub(super) hex_buttons: TemplateChild<gtk::Grid>,
    /// The 64 bits of the display's number.
    #[template_child]
    pub(super) bit_panel: TemplateChild<gtk::Grid>,
    /// The bit number 48, shown at the end of a row in the narrow layout.
    #[template_child]
    pub(super) bit_marker_label_48: TemplateChild<gtk::Label>,
    /// The bit number 16, shown at the end of a row in the narrow layout.
    #[template_child]
    pub(super) bit_marker_label_16: TemplateChild<gtk::Label>,
    /// The radix key.
    #[template_child]
    pub(super) calc_numeric_point_button: TemplateChild<gtk::Button>,
    /// The variables key.
    #[template_child]
    pub(super) calc_memory_button: TemplateChild<gtk::MenuButton>,
    /// The functions key.
    #[template_child]
    pub(super) calc_function_button: TemplateChild<gtk::MenuButton>,
    /// The inverse key.
    #[template_child]
    pub(super) calc_inverse_modifier_button: TemplateChild<gtk::ToggleButton>,
    /// The key of a power of ten, written in the base.
    #[template_child]
    pub(super) calc_base_10_exponential_button: TemplateChild<gtk::Button>,
    /// The key of a power of two, written in the base.
    #[template_child]
    pub(super) calc_base_2_exponential_button: TemplateChild<gtk::Button>,
    /// The base menu.
    #[template_child]
    pub(super) calc_base_button: TemplateChild<gtk::MenuButton>,
    /// The word size menu.
    #[template_child]
    pub(super) calc_word_size_button: TemplateChild<gtk::MenuButton>,
    /// The dialog that inserts a character's code.
    #[template_child]
    pub(super) character_code_dialog: TemplateChild<adw::Dialog>,
    /// The character.
    #[template_child]
    pub(super) character_entry: TemplateChild<adw::EntryRow>,
    /// The code: a code point, its UTF-8 bytes or its UTF-16 units.
    #[template_child]
    pub(super) convert_to_combo: TemplateChild<adw::ComboRow>,
    /// The equation the keys edit.
    #[property(get, set, construct_only)]
    pub(super) equation: OnceCell<Equation>,
    /// The bit keys, by bit.
    pub(super) bits: RefCell<Vec<Option<gtk::Button>>>,
    /// The digit keys, by digit; zero, which is not among them, is `None`.
    pub(super) digits: RefCell<Vec<Option<gtk::Button>>>,
}

#[glib::object_subclass]
impl ObjectSubclass for ProgrammingPanel {
    const NAME: &'static str = "AtomosCalculatorProgrammingPanel";
    type Type = super::ProgrammingPanel;
    type ParentType = adw::BreakpointBin;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
        class.bind_template_instance_callbacks();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for ProgrammingPanel {
    fn dispose(&self) {
        self.character_code_dialog.force_close();
    }
}

impl WidgetImpl for ProgrammingPanel {}

impl BreakpointBinImpl for ProgrammingPanel {}
