// SPDX-License-Identifier: Apache-2.0
//
// From MiniJinja 2.24.0 by Armin Ronacher, under the Apache License 2.0, and
// changed for atomos as docs/decisions/0030-the-template-engine-is-ours.md
// records.

//! The compiler: source to tokens to a syntax tree to instructions.
pub(crate) mod ast;
pub(crate) mod codegen;
pub(crate) mod instructions;
pub(crate) mod lexer;
pub(crate) mod parser;
pub(crate) mod tokens;
