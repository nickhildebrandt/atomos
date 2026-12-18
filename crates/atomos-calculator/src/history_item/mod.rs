// SPDX-License-Identifier: GPL-3.0-or-later

//! A solve of the history, as the history's list model holds it: the
//! equation, its answer as written, and the number a change of format
//! writes anew (GNOME Calculator 51.1's `HistoryEntry` fields,
//! `src/math-history.vala`). The history's rows are made from it and bound
//! to it.

mod imp;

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

    /// Writes the answer anew, as the equation now writes numbers; a saved
    /// answer stays as it was written, as upstream.
    pub fn rewrite(&self, equation: &Equation) {
        let written = self
            .imp()
            .number
            .borrow()
            .as_ref()
            .map(|(number, base)| equation.written(number, *base));
        if let Some(written) = written {
            self.set_answer(written);
        }
    }
}
