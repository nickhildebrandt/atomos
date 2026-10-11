// SPDX-License-Identifier: Apache-2.0
//
// From MiniJinja 2.24.0 by Armin Ronacher, under the Apache License 2.0, and
// changed for atomos as docs/decisions/0030-the-template-engine-is-ours.md
// records.

use std::borrow::Cow;
use std::cell::Cell;
use std::fmt;

use crate::compiler::instructions::Instructions;
use crate::environment::Environment;
use crate::error::{Error, ErrorKind};
use crate::output::Output;
use crate::utils::AutoEscape;
use crate::value::{ArgType, Value};
use crate::vm::context::Context;

use crate::vm::fuel::FuelTracker;

/// A render as it goes: what a formatter or a filter is handed to ask the
/// engine where it is -- the names in scope, the escaping, the fuel.
pub struct State<'template, 'env> {
    pub(crate) ctx: Context<'env>,
    pub(crate) auto_escape: Cell<AutoEscape>,
    pub(crate) instructions: &'template Instructions<'env>,
    pub(crate) fuel_tracker: FuelTracker,
}

impl fmt::Debug for State<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut ds = f.debug_struct("State");
        ds.field("name", &self.instructions.name());
        ds.field("auto_escape", &self.auto_escape.get());
        ds.field("ctx", &self.ctx);
        ds.field("env", &self.env());
        ds.finish()
    }
}

impl<'template, 'env> State<'template, 'env> {
    /// Creates a new state.
    pub(crate) fn new(
        ctx: Context<'env>,
        instructions: &'template Instructions<'env>,
    ) -> State<'template, 'env> {
        State {
            // Jinja2's default: escaped only in an `autoescape` block.
            auto_escape: Cell::new(AutoEscape::None),
            instructions,
            fuel_tracker: FuelTracker::new(ctx.env().fuel()),
            ctx,
        }
    }

    /// Returns a reference to the current environment.
    #[inline]
    pub(crate) fn env(&self) -> &'env Environment<'env> {
        self.ctx.env()
    }

    /// Returns the current value of the auto escape flag.
    #[inline]
    pub(crate) fn auto_escape(&self) -> AutoEscape {
        self.auto_escape.get()
    }

    /// The value of a name in scope: set in the template, in the context, or
    /// a global.
    #[inline]
    pub(crate) fn lookup(&self, name: &str) -> Option<Value> {
        self.ctx.load(name)
    }

    /// Formats a value to a string using the formatter on the environment.
    pub(crate) fn format(&self, value: &Value) -> Result<String, Error> {
        let mut rv = String::new();
        let mut out = Output::new(&mut rv);
        self.env().format(value, self, &mut out).map(|()| rv)
    }

    /// Spends fuel on `amount` items built at once by a filter or a function
    /// -- so that a template asking for a billion of them runs out of fuel
    /// rather than of memory.
    pub(crate) fn spend(&self, amount: usize) -> Result<(), Error> {
        self.fuel_tracker
            .consume(u64::try_from(amount).unwrap_or(u64::MAX))
    }

    /// Spends fuel on `bytes` of text written or made.
    pub(crate) fn spend_text(&self, bytes: usize) -> Result<(), Error> {
        self.fuel_tracker.consume_text(bytes)
    }

    /// A value's text, as `{{ }}` prints it unescaped -- for a formatter that
    /// writes it some other way. Text is as it is; anything else is written
    /// out, paid for in fuel.
    ///
    /// # Errors
    ///
    /// Text past 16 MiB, which a list holding one list many times over
    /// reaches long before memory runs out; and running out of fuel.
    pub fn text_of<'v>(&self, value: &'v Value) -> Result<Cow<'v, str>, Error> {
        let text = ok!(crate::utils::text_of(value));
        if let Cow::Owned(ref made) = text {
            ok!(self.spend_text(made.len()));
        }
        Ok(text)
    }

    /// The fuel this render has spent and has left
    /// ([`Environment::set_fuel`]).
    #[must_use]
    pub fn fuel_levels(&self) -> (u64, u64) {
        (self.fuel_tracker.consumed(), self.fuel_tracker.remaining())
    }
}

impl<'a> ArgType<'a> for &State<'_, '_> {
    type Output = &'a State<'a, 'a>;

    fn from_value(_value: Option<&'a Value>) -> Result<Self::Output, Error> {
        Err(Error::new(
            ErrorKind::InvalidOperation,
            "cannot use state type in this position",
        ))
    }

    fn from_state_and_value(
        state: Option<&'a State>,
        _value: Option<&'a Value>,
    ) -> Result<(Self::Output, usize), Error> {
        match state {
            None => Err(Error::new(ErrorKind::InvalidOperation, "state unavailable")),
            Some(state) => Ok((state, 0)),
        }
    }
}
