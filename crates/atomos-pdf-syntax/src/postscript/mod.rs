// SPDX-License-Identifier: Apache-2.0
//
// From hayro-postscript at upstream commit abc33a272 by Laurenz Stampfl
// and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md); the
// surface of one lexer with one reading method, typed errors with byte
// offsets, 32-bit integers, strings checked when lexed, procedures lexed
// whole under a bound on their nesting and the budget of the work and of
// the strings' bytes are atomos's own.

//! The PostScript lexer that `CMap` files (ISO 32000-2 section 9.10.3, Adobe's
//! `CMap` format) and Type 4 functions (section 7.10.5) share. It lives in
//! the syntax crate because both the fonts and the interpreter reach it.
//!
//! The grammar is that of the PostScript Language Reference, third
//! edition, section 3.2:
//!
//! ```text
//! program   = (trivia | token)*
//! trivia    = white-space | comment                          (3.2.1, 3.2.2)
//! token     = number                                         (3.2.3)
//!           | string                                         (3.2.4)
//!           | name                                           (3.2.5, 3.12.2)
//!           | procedure                                      (3.2.7)
//!           | "[" | "]" | "<<" | ">>"                        (3.2.6, 3.2.8)
//! number    = integer | real | radix
//! string    = "(" literal ")" | "<" hex ">" | "<~" ascii85 "~>"
//! name      = "/" regular* | "//" regular* | regular+
//! procedure = "{" (trivia | token)* "}"
//! ```
//!
//! Each production is set out in the module that reads it. A [`Lexer`]
//! gives a [`Token`] at a time: a [`Number`], a [`Name`] -- the marks of
//! arrays and dictionaries among them, as executable names, so that the
//! caller builds its own -- a [`String`], decoded when asked, or a
//! [`Procedure`], whose tokens a lexer of their own reads. A token that
//! is not well formed is an [`Error`] that names its byte offset. The
//! lexer never panics, never loops without moving forward, and allocates
//! nothing; procedures nest at most [`NESTING`] levels deep; the work of
//! reading is spent of the budget a lexer is given, and a string's bytes
//! decoded are reserved of a budget (REQ-PDF-5, REQ-PDF-6).

mod error;
mod lexer;
mod name;
mod number;
mod procedure;
mod reader;
mod string;
mod token;

pub use error::Error;
pub use lexer::Lexer;
pub use name::Name;
pub use number::Number;
pub use procedure::Procedure;
pub use string::String;
pub use token::Token;

/// The deepest that procedures nest, the outermost counted as the first:
/// the ceiling of the syntax's objects
/// ([`Limits::nesting`](crate::context::Limits::nesting) of
/// [`Limits::DEFAULT`](crate::context::Limits::DEFAULT)), here a constant
/// because a lexer is given bytes alone.
pub const NESTING: usize = crate::context::Limits::DEFAULT.nesting();
