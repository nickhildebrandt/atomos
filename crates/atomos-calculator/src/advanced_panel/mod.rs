// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/buttons-advanced.vala`; ported to Rust, the basic keys the
//! shared keypad's, written once for three panels.
//!
//! The keys of the advanced mode: the basic keys and the functions --
//! trigonometry, powers, logarithms, complex parts, the angle unit and the
//! factorisation (GNOME Calculator's `AdvancedButtonPanel`,
//! `src/buttons-advanced.vala`).

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_calculator_model::text::Text;

use crate::equation::Equation;
use crate::messages::{self, translated};
use crate::panel;
use crate::settings::AngleUnits;
use crate::sheet::Sheet;

glib::wrapper! {
    /// The keys of the advanced mode.
    pub struct AdvancedPanel(ObjectSubclass<imp::AdvancedPanel>)
        @extends adw::BreakpointBin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl AdvancedPanel {
    /// The panel of a tab.
    #[must_use]
    pub fn new(sheet: &Sheet) -> Self {
        let panel: Self = glib::Object::new();
        let imp = panel.imp();
        let equation = sheet.equation();
        let _ = imp.equation.set(equation.clone());
        panel::left_to_right(&[
            imp.carousel.upcast_ref(),
            imp.carousel_dots.upcast_ref(),
            imp.math_box.upcast_ref(),
            imp.advanced.upcast_ref(),
        ]);
        imp.basic.attach(&equation);
        panel::home(&imp.carousel, sheet);
        panel::bind_inverse(&imp.calc_inverse_modifier_button, sheet);
        let actions = gio::SimpleActionGroup::new();
        // The action's name is upstream's.
        let factorise = gio::SimpleAction::new("factorize", None);
        factorise.connect_activate(glib::clone!(
            #[weak]
            equation,
            move |_, _| equation.factorise()
        ));
        actions.add_action(&factorise);
        let angle = gio::SimpleAction::new("set-angle-units", None);
        angle.connect_activate(glib::clone!(
            #[weak]
            equation,
            move |_, _| equation.step_angle_units()
        ));
        actions.add_action(&angle);
        panel.insert_action_group("cal", Some(&actions));
        let key = &*imp.calc_angle_units_button;
        equation
            .bind_property("angle-units", key, "label")
            .transform_to(|_, units: AngleUnits| Some(said_of(units).0))
            .sync_create()
            .build();
        equation
            .bind_property("angle-units", key, "tooltip-text")
            .transform_to(|_, units: AngleUnits| Some(said_of(units).1))
            .sync_create()
            .build();
        equation.connect_angle_units_notify(glib::clone!(
            #[weak]
            panel,
            move |equation| panel.name_angle_key(equation)
        ));
        panel.name_angle_key(&equation);
        panel
    }

    /// Names the angle key by its tooltip.
    //
    // A mirror, not a binding: an accessible name is an accessible
    // property, which no GObject property carries.
    fn name_angle_key(&self, equation: &Equation) {
        let said = said_of(equation.angle_units()).1;
        self.imp()
            .calc_angle_units_button
            .update_property(&[gtk::accessible::Property::Label(&said)]);
    }
}

/// The angle key's label for a unit, as upstream, and its tooltip.
fn said_of(units: AngleUnits) -> (&'static str, String) {
    let (symbol, name) = match units {
        AngleUnits::Radians => ("Rad", messages::RADIANS),
        AngleUnits::Degrees => ("Deg", messages::DEGREES),
        AngleUnits::Gradians => ("Grad", messages::GRADIANS),
    };
    let said = messages::text(&Text::with(messages::ANGLE_UNIT, &[&translated(name)]));
    (symbol, said)
}
