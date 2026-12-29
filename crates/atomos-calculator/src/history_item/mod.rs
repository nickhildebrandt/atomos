// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/math-history.vala`; ported to Rust, a row's fields a list
//! model's item the pane's rows are bound to.
//!
//! A solve of the history, as the history's list model holds it: the
//! equation, its answer as written, and the number a change of format
//! writes anew (GNOME Calculator's `HistoryEntry` fields,
//! `src/math-history.vala`). The history pane's rows are bound to it.

mod imp;

use atomos_calculator_model::history::Calculation;
use atomos_calculator_model::number::Number;
use gtk::subclass::prelude::*;

use crate::equation::Equation;

glib::wrapper! {
    /// A solve of the history.
    pub struct HistoryItem(ObjectSubclass<imp::HistoryItem>);
}

impl HistoryItem {
    /// A solve's answer, written as the equation writes numbers.
    #[must_use]
    pub fn answered(equation: &str, number: Number, base: u32, written: &str) -> Self {
        let item = Self::saved(equation, written);
        item.imp().number.replace(Some((number, base)));
        item
    }

    /// A solve restored from the saved history, its answer only text.
    #[must_use]
    pub fn saved(equation: &str, answer: &str) -> Self {
        glib::Object::builder()
            .property("equation", equation)
            .property("answer", answer)
            .build()
    }

    /// The calculation the item shows: its equation and its answer.
    #[must_use]
    pub fn calculation(&self) -> Calculation {
        Calculation::new(self.equation(), self.answer())
    }

    /// Writes the answer anew, as the equation now writes numbers, and
    /// returns it; a saved answer stays as it was written, as upstream, and
    /// is not returned.
    #[must_use]
    pub fn rewrite(&self, equation: &Equation) -> Option<String> {
        let written = self
            .imp()
            .number
            .borrow()
            .as_ref()
            .map(|(number, base)| equation.written(number, *base))?;
        self.set_answer(written.clone());
        Some(written)
    }
}
