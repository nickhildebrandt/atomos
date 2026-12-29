// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/buttons-conversion.vala`; ported to Rust, without the
//! exchange rates' details.
//!
//! The conversion panel's subclass.

#![expect(
    clippy::disallowed_types,
    reason = "the template's stack, held by its widget's struct and given its kind by atomos_desktop_kit::motion as the widget is constructed (rulebook R20.8); the module's, since gtk4-macros' CompositeTemplate names each child's type again in an impl of its own"
)]

use std::cell::RefCell;

use adw::subclass::prelude::*;

/// The conversion panel's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate)]
#[template(file = "../../data/ui/conversion_panel.ui")]
pub struct ConversionPanel {
    /// The keys.
    #[template_child]
    pub(super) basic: TemplateChild<gtk::Grid>,
    /// The digits up to nine.
    #[template_child]
    pub(super) dec_buttons: TemplateChild<gtk::Grid>,
    /// The digits up to F, shown in the number bases.
    #[template_child]
    pub(super) hex_buttons: TemplateChild<gtk::Grid>,
    /// The radix key.
    #[template_child]
    pub(super) calc_numeric_point_button: TemplateChild<gtk::Button>,
    /// The key that changes with the unit: degrees, pi, a minus, nothing.
    #[template_child]
    pub(super) calc_mutable_button: TemplateChild<gtk::Stack>,
    /// The digit keys of the number bases, by digit.
    pub(super) digits: RefCell<Vec<gtk::Button>>,
}

#[glib::object_subclass]
impl ObjectSubclass for ConversionPanel {
    const NAME: &'static str = "AtomosCalculatorConversionPanel";
    type Type = super::ConversionPanel;
    type ParentType = adw::Bin;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

impl ObjectImpl for ConversionPanel {
    fn constructed(&self) {
        self.parent_constructed();
        // The mutable key is one key's face: it changes at once.
        atomos_desktop_kit::motion::instant(&self.calc_mutable_button);
    }
}

impl WidgetImpl for ConversionPanel {}

impl BinImpl for ConversionPanel {}
