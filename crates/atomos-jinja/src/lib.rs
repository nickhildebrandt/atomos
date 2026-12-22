// SPDX-License-Identifier: Apache-2.0
//
// From MiniJinja 2.24.0 by Armin Ronacher, under the Apache License 2.0, whose
// terms and origin this crate's ATTRIBUTION.md states; adopted and changed for
// atomos as decision 0030 records.

//! The Jinja2 template engine atomos renders with.
//!
//! A template, compiled once, and a context: text out, or an error that says
//! where. Real Jinja2 -- loops, conditions, expressions, filters, tests --
//! and, where this engine and Python's Jinja2 could answer differently, held
//! to Python's answer: an engine that is Jinja2 except in one place is worse
//! than one that is Jinja2
//! ([decision 0014](../../../docs/decisions/0014-minijinja-for-templates.md)).
//!
//! It began as [MiniJinja](https://github.com/mitsuhiko/minijinja) 2.24.0 and
//! is atomos's own now: cut to what atomos renders with, every fault a
//! template could reach mended, every panic a template could cause gone, and
//! held to this repository's rules like any other crate
//! ([decision 0030](../../../docs/decisions/0030-the-template-engine-is-ours.md)).
//!
//! ```text
//! let environment = Environment::new();      // filters, tests, globals
//! let template = environment.template_from_named_str("motd", "Hello {{ name }}!")?;
//! template.render_to_write(context, &mut out)?;
//! ```
//!
//! ## What it does not do
//!
//! - **Reach anything.** No loader, so no `{% include %}`, `{% import %}` or
//!   `{% extends %}`; no process, no file, no clock. A template is the text it
//!   was given.
//! - **Grow without bound.** A template's work is metered in fuel
//!   ([`Environment::set_fuel`]), its source is held to 16 MiB, its nesting to a
//!   depth, and every filter that builds many items at once pays for each.
//! - **Take a second syntax.** `{{ }}`, `{% %}` and `{# #}`, as Jinja2 has them.
//!
//! ## Where it is Python's, and where it is held tighter
//!
//! Numbers compare exactly across integers and floats; `//` and `%` round
//! toward negative infinity; a division by nought is refused; a float prints
//! as Python's `repr`; `|format` is Python's `%`. Where Python has integers
//! of any size, this engine has 128 bits and refuses past them. Where Python
//! would allocate whatever a width asks for, a width or a precision past
//! 65535 is refused.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod bounds;
mod case;
mod compiler;
mod defaults;
mod entities;
mod environment;
mod error;
mod escaping;
mod filters;
mod functions;
mod html;
mod json;
mod macros;
mod numeric;
mod output;
mod predicates;
mod printf;
mod repr;
mod splitting;
mod template;
mod textwrap;
mod undefined;
mod unicode;
mod value;
mod vm;

pub use environment::{DEFAULT_FUEL, Environment};
pub use error::{Error, ErrorKind};
pub use output::Output;
pub use template::Template;
pub use value::{DynObject, Enumerator, Object, ObjectRepr, Value, ValueIter, ValueKind};
pub use vm::State;
