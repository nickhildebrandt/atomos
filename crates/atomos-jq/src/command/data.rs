// SPDX-License-Identifier: Apache-2.0
//
// From jaq-all 0.4.0's `src/data.rs` by Michael Faerber, under the MIT
// licence, whose notice is in this crate's ATTRIBUTION.md; adopted and
// changed for atomos as roadmap M24.46 records.

//! Follows `jaq-all`: `src/data.rs`; `input_filename`, `env`, `debug` and
//! `stderr` read and write the command's context.
//!
//! What a filter of the command runs with: the compiled filter's table,
//! the inputs `input` and `inputs` take, the file being read, `$ENV`, and
//! the text `debug` and `stderr` say -- and the definitions and native
//! filters the command compiles with.

use std::cell::RefCell;
use std::io::Write;

use crate::language::box_iter::box_once;
use crate::language::data::HasLut;
use crate::language::load::parse::Def;
use crate::language::native::{self, Fun, v};
use crate::language::{DataT, Lut, RunPtr};
use crate::library::HasMessages;
use crate::library::input::{HasInputs, RcIter};
use crate::value::{Value, ValueResult};

/// The kind of data the command's filters run with.
#[derive(Debug)]
pub(crate) struct Kind;

impl DataT for Kind {
    type V<'a> = Value;
    type Data<'a> = &'a Data<'a>;
}

/// The command's filter, compiled.
pub(crate) type Filter = crate::language::Filter<Kind>;

/// The inputs, shared by the command's loop and `input` and `inputs`.
pub(crate) type Inputs<'a> = RcIter<dyn Iterator<Item = ValueResult> + 'a>;

/// What a filter of the command runs with.
pub(crate) struct Data<'a> {
    /// The compiled filter's table.
    pub(crate) lut: &'a Lut<Kind>,
    /// The inputs.
    pub(crate) inputs: &'a Inputs<'a>,
    /// The name of the file being read, `input_filename`; `null` for
    /// standard input.
    pub(crate) filename: &'a RefCell<Value>,
    /// The environment, `$ENV` and `env`.
    pub(crate) environment: Value,
    /// Standard error, where `debug`, `stderr` and `halt_error` say their
    /// text at once, as in jq, and the command its errors.
    pub(crate) messages: &'a RefCell<&'a mut dyn Write>,
}

impl<'a> HasLut<'a, Kind> for &'a Data<'a> {
    fn lut(&self) -> &'a Lut<Kind> {
        self.lut
    }
}

impl<'a> HasInputs<'a, Value> for &'a Data<'a> {
    fn inputs(&self) -> &'a Inputs<'a> {
        self.inputs
    }
}

impl HasMessages<Value> for &Data<'_> {
    fn debug(&self, value: &Value) {
        let said = format!("[\"DEBUG:\",{}]\n", value.to_json());
        say(&mut **self.messages.borrow_mut(), said.as_bytes());
    }

    fn stderr(&self, text: &str) {
        say(&mut **self.messages.borrow_mut(), text.as_bytes());
    }
}

/// Writes `said` on standard error.
fn say(error: &mut dyn Write, said: &[u8]) {
    // Standard error failing leaves nothing to say it on.
    let _ = error.write_all(said);
}

/// The definitions the command compiles with: the language's, the
/// library's and the values'.
pub(crate) fn definitions() -> impl Iterator<Item = Def<&'static str>> {
    crate::language::defs()
        .chain(crate::library::defs())
        .chain(crate::value::defs())
}

/// The native filters the command compiles with: the language's, the
/// library's, the values', `input` and `inputs`, and the command's own.
pub(crate) fn natives() -> impl Iterator<Item = Fun<Kind>> {
    let run = native::run::<Kind>;
    crate::language::funs::<Kind>()
        .chain(crate::library::funs::<Kind>())
        .chain(
            crate::value::natives::<Kind>()
                .into_vec()
                .into_iter()
                .map(run),
        )
        .chain(
            crate::library::input::funs::<Kind>()
                .into_vec()
                .into_iter()
                .map(run),
        )
        .chain(own().into_vec().into_iter().map(run))
}

/// The command's own native filters: those that reach what the command
/// holds -- the file being read, the environment -- and `halt_error`'s
/// text, a string's own and any other value's JSON on a line.
fn own() -> Box<[native::Filter<RunPtr<Kind>>]> {
    Box::new([
        ("input_filename", v(0), |cv| {
            box_once(Ok(cv.0.data().filename.borrow().clone()))
        }),
        ("env", v(0), |cv| {
            box_once(Ok(cv.0.data().environment.clone()))
        }),
        ("halt_error_empty", v(0), |cv| {
            let mut messages = cv.0.data().messages.borrow_mut();
            match &cv.1 {
                Value::String(text) => say(&mut **messages, text.as_bytes()),
                value => say(&mut **messages, format!("{}\n", value.to_json()).as_bytes()),
            }
            Box::new(std::iter::empty())
        }),
    ])
}
