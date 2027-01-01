// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/buttons-advanced.vala`; ported to Rust, the Vala class's
//! template children a gtk-rs subclass.
//!
//! The advanced panel's subclass.

use std::cell::OnceCell;

use adw::prelude::*;
use adw::subclass::prelude::*;

use crate::equation::Equation;
use crate::keypad::Keypad;

/// The advanced panel's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate)]
#[template(file = "../../data/ui/advanced_panel.ui")]
pub struct AdvancedPanel {
    /// The narrow window's pages.
    #[template_child]
    pub(super) carousel: TemplateChild<adw::Carousel>,
    /// The carousel's dots.
    #[template_child]
    pub(super) carousel_dots: TemplateChild<adw::CarouselIndicatorDots>,
    /// The wide window's row of both grids.
    #[template_child]
    pub(super) math_box: TemplateChild<gtk::Box>,
    /// The keys of the basic mode.
    #[template_child]
    pub(super) basic: TemplateChild<Keypad>,
    /// The functions.
    #[template_child]
    pub(super) advanced: TemplateChild<gtk::Grid>,
    /// The inverse key.
    #[template_child]
    pub(super) calc_inverse_modifier_button: TemplateChild<gtk::ToggleButton>,
    /// The angle unit key.
    #[template_child]
    pub(super) calc_angle_units_button: TemplateChild<gtk::Button>,
    /// The equation the keys edit.
    pub(super) equation: OnceCell<Equation>,
}

#[glib::object_subclass]
impl ObjectSubclass for AdvancedPanel {
    const NAME: &'static str = "AtomosCalculatorAdvancedPanel";
    type Type = super::AdvancedPanel;
    type ParentType = adw::BreakpointBin;

    fn class_init(class: &mut Self::Class) {
        Keypad::ensure_type();
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

impl ObjectImpl for AdvancedPanel {}

impl WidgetImpl for AdvancedPanel {}

impl BreakpointBinImpl for AdvancedPanel {}
