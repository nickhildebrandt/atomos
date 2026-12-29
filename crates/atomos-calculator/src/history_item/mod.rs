// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/math-history.vala`; ported to Rust, a row's fields a list
//! model's item the pane's rows are bound to.
//!
//! A solve of the history, as the history's list model holds it: the
//! equation, its answer as shown -- its text, its form and its marker
//! (Q-601) -- its exact value, the number a change of format writes anew
//! and the solve that made it (GNOME Calculator's `HistoryEntry` fields,
//! `src/math-history.vala`). The history pane's rows are bound to it.

mod imp;

use atomos_calculator_model::form::{Form, Shown};
use atomos_calculator_model::history::Calculation;
use atomos_calculator_model::number::Number;
use gtk::subclass::prelude::*;

use crate::equation::Equation;

glib::wrapper! {
    /// A solve of the history.
    pub struct HistoryItem(ObjectSubclass<imp::HistoryItem>);
}

impl HistoryItem {
    /// A solve's answer, shown as the equation shows numbers: the
    /// calculation kept, the number and base a change of format writes
    /// anew, and the solve that made it.
    #[must_use]
    pub fn answered(calculation: &Calculation, number: Number, base: u32, solve: u64) -> Self {
        let item = Self::saved(calculation);
        item.imp().number.replace(Some((number, base)));
        item.imp().solve.set(Some(solve));
        item
    }

    /// A solve restored from the saved history: its answer as it was
    /// shown, and its exact value where it had one.
    #[must_use]
    pub fn saved(calculation: &Calculation) -> Self {
        let item: Self = glib::Object::builder()
            .property("equation", &calculation.equation)
            .property("answer", &calculation.answer)
            .property("approximate", calculation.approximate)
            .build();
        item.imp().calculation.replace(calculation.clone());
        item
    }

    /// The calculation the item shows: its equation, its answer as shown
    /// and its exact value.
    #[must_use]
    pub fn calculation(&self) -> Calculation {
        self.imp().calculation.borrow().clone()
    }

    /// Shows the answer anew in `form`, as the equation now shows numbers,
    /// and returns it; a saved answer stays as it was shown, as upstream,
    /// and is not returned.
    #[must_use]
    pub fn rewrite(&self, equation: &Equation, form: Form) -> Option<Shown> {
        let shown = self
            .imp()
            .number
            .borrow()
            .as_ref()
            .map(|(number, base)| equation.shown(number, *base, form))?;
        self.set_answer(shown.text.clone());
        self.set_approximate(shown.approximate);
        let mut calculation = self.imp().calculation.borrow_mut();
        calculation.answer.clone_from(&shown.text);
        calculation.form = shown.form;
        calculation.approximate = shown.approximate;
        Some(shown)
    }

    /// The form the answer is shown in.
    #[must_use]
    pub fn form(&self) -> Form {
        self.imp().calculation.borrow().form
    }

    /// Whether the solve `solve` made the item's answer.
    #[must_use]
    pub fn is_answer_of(&self, solve: u64) -> bool {
        self.imp().solve.get() == Some(solve)
    }
}
