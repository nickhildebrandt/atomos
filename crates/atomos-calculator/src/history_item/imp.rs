// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/math-history.vala`; ported to Rust, a list model's item
//! where upstream's rows were the only list.
//!
//! The history item's subclass.

use std::cell::{Cell, RefCell};

use atomos_calculator_model::history::Calculation;
use atomos_calculator_model::number::Number;
use gtk::prelude::*;
use gtk::subclass::prelude::*;

/// The history item's subclass.
#[derive(Debug, Default, glib::Properties)]
#[properties(wrapper_type = super::HistoryItem)]
pub struct HistoryItem {
    /// The equation, as the person wrote it.
    #[property(get, set, construct_only)]
    pub(super) equation: RefCell<String>,
    /// The answer, as shown.
    #[property(get, set)]
    pub(super) answer: RefCell<String>,
    /// Whether the answer's text is not its value, marked "\u{2248}".
    #[property(get, set)]
    pub(super) approximate: Cell<bool>,
    /// The calculation as kept: beside the text and the marker the
    /// properties show, its answer's form and its exact value.
    pub(super) calculation: RefCell<Calculation>,
    /// The solve that made the answer, which the display names while it
    /// shows that answer; none for one restored from the saved history.
    pub(super) solve: Cell<Option<u64>>,
    /// The answer and its base, which a change of format writes anew; a
    /// solve restored from the saved history has only its text, as
    /// upstream.
    pub(super) number: RefCell<Option<(Number, u32)>>,
}

#[glib::object_subclass]
impl ObjectSubclass for HistoryItem {
    const NAME: &'static str = "AtomosCalculatorHistoryItem";
    type Type = super::HistoryItem;
}

#[glib::derived_properties]
impl ObjectImpl for HistoryItem {}
