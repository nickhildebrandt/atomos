// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/math-history.vala`; ported to Rust, without the rows, the
//! history capped and searchable.
//!
//! The history of a window's calculations: what src/math-history.vala's
//! `HistoryView` decided about its rows, without its rows.
//!
//! A [`History`] holds [`Calculation`]s newest first, at most [`LIMIT`]. A
//! solve adds its calculation unless its equation is the newest one's, as
//! upstream's `insert_entry` refused a repeated `last_equation`; a
//! calculation restored from the saved tape is kept as it was written, as
//! upstream's `load_entry` kept it. Upstream's tape grew without bound in
//! the person's settings (the porting specification, 13 #30); here a
//! history never holds more than [`LIMIT`], the newest kept, and so never
//! does its tape.
//!
//! The tape, a worksheet's `calculation` entries
//! ([`crate::workspace::worksheet`]), lists the calculations oldest first,
//! the order upstream's settings wrote it in: the
//! history reads it with [`History::restored`] and writes it with
//! [`History::tape`], and a history restored from its own tape is the same
//! history.
//!
//! A search keeps the calculations whose equation or answer holds the
//! query, whatever the case of either ([`Calculation::matches`]), and Copy
//! Calculation copies a calculation's one line, `equation = answer` or
//! `equation \u{2248} answer` for an answer marked approximate, its
//! [`Display`](fmt::Display).

use std::collections::VecDeque;
use std::fmt;

use atomos_matching::folded;
use atomos_multiprecision::Rational;

use crate::form::{FRACTION_SLASH, Form, Shown};

/// The most calculations a history holds, and so its tape.
pub const LIMIT: usize = 100;

/// The most calculations a window's history shows at once, at the height
/// the window opens at: beyond it the history is searched, not only read.
pub const SCREENFUL: usize = 8;

/// One calculation: its equation as the person wrote it, its answer as it
/// is shown -- its text, the form it is in and its marker -- and the exact
/// value it stands for, where the answer had one (Q-601).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Calculation {
    /// The equation, as the person wrote it.
    pub equation: String,
    /// The answer, as shown.
    pub answer: String,
    /// The form the answer is shown in.
    pub form: Form,
    /// Whether the answer's text is not its value, marked "\u{2248}".
    pub approximate: bool,
    /// The exact rational the answer stands for, where it had one.
    pub value: Option<Rational>,
}

impl Calculation {
    /// A calculation of an equation, its answer as shown, and the exact
    /// value of the answer where it has one.
    #[must_use]
    pub fn new(equation: impl Into<String>, shown: Shown, value: Option<Rational>) -> Self {
        Self {
            equation: equation.into(),
            answer: shown.text,
            form: shown.form,
            approximate: shown.approximate,
            value,
        }
    }

    /// The answer as shown: its text, its form and its marker.
    #[must_use]
    pub fn shown(&self) -> Shown {
        Shown {
            text: self.answer.clone(),
            form: self.form,
            approximate: self.approximate,
        }
    }

    /// Whether a search for `query` keeps the calculation: its equation or
    /// its answer holds the query, both folded by the desktop's one folding
    /// ([`atomos_matching::folded`], decision 0205) -- case, accents and
    /// compatibility forms aside, as every text filter of the desktop
    /// folds; and a fraction's slash, U+2044, found by the solidus one
    /// types (Q-601). An empty query, or one that folds to nothing, keeps
    /// every calculation.
    ///
    /// The folding is of each character alone, never of the text as a
    /// whole, so that a piece of a text folds as the same piece inside it:
    /// `str::to_lowercase` would write a capital sigma at the end of a word
    /// as the final sigma. The unit symbols and function names the engine
    /// looks up are not folded: they are identifiers, where the angstrom
    /// and the ampere are two.
    #[must_use]
    pub fn matches(&self, query: &str) -> bool {
        let searched = |text: &str| folded(text).replace(FRACTION_SLASH, "/");
        let query = searched(query);
        searched(&self.equation).contains(&query) || searched(&self.answer).contains(&query)
    }
}

impl fmt::Display for Calculation {
    /// The calculation's one line, `equation = answer`, which Copy
    /// Calculation copies; `equation \u{2248} answer` where the answer is
    /// marked approximate.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let relation = if self.approximate { '\u{2248}' } else { '=' };
        write!(formatter, "{} {relation} {}", self.equation, self.answer)
    }
}

/// What [`History::add`] did, which a list that shows the history does
/// after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Addition {
    /// The calculation's equation is the newest one's: nothing changed.
    Repeated,
    /// The calculation is the newest, at position 0.
    Added,
    /// The calculation is the newest, at position 0, and the oldest, which
    /// was at position [`LIMIT`] - 1, is gone.
    Displaced,
}

/// A window's calculations, newest first, at most [`LIMIT`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct History {
    /// The calculations, newest first.
    calculations: VecDeque<Calculation>,
}

impl History {
    /// An empty history.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The history a tape keeps, its calculations oldest first: each kept
    /// as written, the newest [`LIMIT`] of them.
    #[must_use]
    pub fn restored(tape: impl IntoIterator<Item = Calculation>) -> Self {
        let mut calculations: VecDeque<Calculation> = tape.into_iter().collect();
        calculations.drain(..calculations.len().saturating_sub(LIMIT));
        calculations.make_contiguous().reverse();
        Self { calculations }
    }

    /// The tape of the history: its calculations oldest first.
    #[must_use]
    pub fn tape(&self) -> Vec<Calculation> {
        self.calculations.iter().rev().cloned().collect()
    }

    /// Adds a solve's calculation as the newest, unless its equation is
    /// the newest one's; past [`LIMIT`] the oldest goes.
    pub fn add(&mut self, calculation: Calculation) -> Addition {
        if self
            .calculations
            .front()
            .is_some_and(|newest| newest.equation == calculation.equation)
        {
            return Addition::Repeated;
        }
        self.calculations.push_front(calculation);
        if self.calculations.len() > LIMIT {
            self.calculations.pop_back();
            Addition::Displaced
        } else {
            Addition::Added
        }
    }

    /// Shows the answer of the calculation at `position` anew, as a change
    /// of the result's format or form shows it; nothing past the last.
    pub fn set_answer(&mut self, position: usize, shown: Shown) {
        if let Some(calculation) = self.calculations.get_mut(position) {
            calculation.answer = shown.text;
            calculation.form = shown.form;
            calculation.approximate = shown.approximate;
        }
    }

    /// Removes every calculation.
    pub fn clear(&mut self) {
        self.calculations.clear();
    }

    /// The calculation at `position`, newest first.
    #[must_use]
    pub fn get(&self, position: usize) -> Option<&Calculation> {
        self.calculations.get(position)
    }

    /// The calculations, newest first.
    pub fn iter(&self) -> impl Iterator<Item = &Calculation> {
        self.calculations.iter()
    }

    /// How many calculations the history holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.calculations.len()
    }

    /// Whether the history holds no calculation.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.calculations.is_empty()
    }

    /// Whether the history holds more than a screenful, and so is searched.
    #[must_use]
    pub fn searchable(&self) -> bool {
        self.calculations.len() > SCREENFUL
    }
}
