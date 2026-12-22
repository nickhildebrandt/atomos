// SPDX-License-Identifier: Apache-2.0
//
// From MiniJinja 2.24.0's `compiler` by Armin Ronacher, under the Apache
// License 2.0 (ATTRIBUTION.md); changed for atomos: without the analysis of a
// template's names.

//! The compiler: source to tokens to a syntax tree to instructions.
pub(crate) mod ast;
pub(crate) mod codegen;
pub(crate) mod instructions;
pub(crate) mod lexer;
pub(crate) mod parser;
pub(crate) mod tokens;
