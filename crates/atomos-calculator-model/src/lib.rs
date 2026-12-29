// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The Calculator's engine, without a screen: GNOME Calculator's
//! language, numbers, units, functions and editing ported to Rust, every
//! evaluation bounded in work.
//!
//! Upstream's `libcalculator` (lib/ of GNOME Calculator) mixed the engine
//! with GTK -- its equation was a `GtkSource.Buffer` -- and kept its state in
//! statics: the precision, the last error, the constants, the managers of
//! functions and units. Here nothing is static and nothing draws: the
//! precision, the budget, the variables and the functions are values handed
//! in, and the program (`atomos-calculator`) shows what comes back. The
//! crate translates nothing either: every message is GNOME Calculator's
//! untranslated `msgid` ([`text`]), which the program looks up in the
//! translations it inherits.
//!
//! The modules, in the order an expression meets them:
//!
//! - [`lexer`] makes tokens of the text, [`parser`] a tree of the tokens,
//!   and the evaluator a [`number::Number`] of the tree, bounded by a
//!   [`budget::Budget`]; [`equation`] is the one call that does all three;
//! - [`number`] is the arithmetic, [`serialiser`] writes a number out, in
//!   one of the [`form`]s a result is shown in, [`units`] and
//!   [`financial`] are the conversions and the financial formulas,
//!   [`constants`], [`functions`] and [`variables`] the names an expression
//!   may use;
//! - [`editor`] is the display's text and its editing, [`session`] what a
//!   solve does with it, and [`history`] the calculations a tab keeps;
//! - [`workspace`] is what a tab holds: its scope of names, the state of
//!   its views, and the worksheet it is written as;
//! - [`algebra`] is what is asked of the computer algebra system, Giac, in
//!   a helper process (decision 0204), and how its answers are read and
//!   checked;
//! - [`answers`] is what the shell's search asks of the engine, in a
//!   confined helper of its own (decision 0262, M22.52);
//! - [`command_line`] is what the program is started with: a view and an
//!   equation for a tab, or an equation to answer without a window.
//!
//! The upstream files each module ports are named in its documentation and
//! in `ATTRIBUTION.md` beside the manifest.

#![forbid(unsafe_code)]

pub mod algebra;
pub mod answers;
pub mod budget;
pub mod command_line;
pub mod constants;
pub mod editor;
pub mod equation;
pub mod error;
mod evaluation;
pub mod financial;
pub mod form;
pub mod functions;
pub mod history;
pub mod lexer;
pub mod number;
pub mod parser;
pub mod serialiser;
pub mod session;
pub mod text;
pub mod units;
pub mod variables;
pub mod workspace;
