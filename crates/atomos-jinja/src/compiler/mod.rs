// SPDX-License-Identifier: Apache-2.0

//! Follows `minijinja`: `minijinja/src/compiler/mod.rs`; changed: without the
//! analysis of a template's names.
//!
//! The compiler: source to tokens to a syntax tree to instructions.
pub(crate) mod ast;
pub(crate) mod codegen;
pub(crate) mod instructions;
pub(crate) mod lexer;
pub(crate) mod parser;
pub(crate) mod tokens;
