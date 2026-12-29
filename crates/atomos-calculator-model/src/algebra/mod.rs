// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The Calculator's algebra: what is asked of Giac, the computer algebra
//! system that runs in a helper process of its own (decision 0204), and
//! what its answers are read as.
//!
//! The way of a question and its answer, each module a step:
//!
//! 1. [`command`]: a [`command::Request`] of the allow-list, its
//!    expressions written in the Calculator's language, is read by the
//!    Calculator's own lexer and parser and lowered ([`LoweringError`] where it is not) into the
//!    algebra's tree ([`expression`]), and printed in Giac's language
//!    ([`printing`]) with every symbol renamed `v0`, `v1`, ...: no text of
//!    the person's reaches Giac.
//! 2. The helper hands the text to Giac and its answer back (the program's
//!    side; `atomos-giac` binds the library).
//! 3. [`answer`]: the answer, read as hostile, by a bounded parser of the
//!    part of Giac's language the allow-list's answers use.
//! 4. [`verification`]: the answer held to the question at sample points
//!    in MPFR, and [`printing`] writes it in the Calculator's language with
//!    the person's names.
//!
//! This model links no Giac: the helper does, and only it. No program asks
//! the steps yet -- the helper and its program are roadmap M12.58 -- so
//! until then the crate's own tests and the `read_giac_answer` fuzz target
//! are their only callers, and the steps stay public for that program.

pub mod answer;
pub mod command;
pub mod expression;
mod lowering;
pub mod printing;
pub mod verification;

pub use lowering::Error as LoweringError;
