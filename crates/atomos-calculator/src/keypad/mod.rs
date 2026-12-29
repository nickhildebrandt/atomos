// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/ui/buttons-basic.blp`, `src/ui/buttons-advanced.blp`,
//! `src/ui/buttons-financial.blp`; ported to Rust, the grid written once where upstream wrote
//! it three times.
//!
//! The keys of the basic mode -- digits, the four operations, the
//! variables and the functions -- which the advanced and the financial
//! panels show too (GNOME Calculator's grid `basic`, written out
//! three times in `buttons-basic.blp`, `buttons-advanced.blp` and
//! `buttons-financial.blp`; here once, in `data/ui/keypad.ui`).

mod imp;

use gtk::prelude::*;
use gtk::subclass::prelude::*;

use crate::equation::Equation;
use crate::function_popover::FunctionPopover;
use crate::variable_popover::VariablePopover;

glib::wrapper! {
    /// The keys of the basic mode.
    pub struct Keypad(ObjectSubclass<imp::Keypad>)
        @extends gtk::Grid, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::Orientable;
}

impl Default for Keypad {
    fn default() -> Self {
        glib::Object::new()
    }
}

impl Keypad {
    /// Connects the keypad to the equation it edits.
    pub fn attach(&self, equation: &Equation) {
        let imp = self.imp();
        equip(equation, &imp.numeric_point, &imp.memory, &imp.function);
        self.set_direction(gtk::TextDirection::Ltr);
    }
}

/// Labels a radix key with the language's radix, and gives the variables and
/// functions keys their popovers, as each upstream panel did. The toggle a
/// screen reader reaches in each is named by its key, whose name says what
/// its "x" and "f(x)" only show.
pub fn equip(
    equation: &Equation,
    point: &gtk::Button,
    memory: &gtk::MenuButton,
    function: &gtk::MenuButton,
) {
    #[expect(
        clippy::disallowed_methods,
        reason = "the decimal point's key shows the locale's radix, a symbol and no command (ci/owners.tsv)"
    )]
    point.set_label(&equation.radix());
    memory.set_popover(Some(&VariablePopover::new(equation)));
    function.set_popover(Some(&FunctionPopover::new(equation)));
    for key in [memory, function] {
        atomos_desktop_kit::accessible::name_toggle(key);
    }
}
