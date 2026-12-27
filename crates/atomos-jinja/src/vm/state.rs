// SPDX-License-Identifier: Apache-2.0
//
// From MiniJinja 2.24.0's `vm::state` by Armin Ronacher, under the Apache
// License 2.0 (ATTRIBUTION.md); changed for atomos: no blocks, macros,
// temporaries or loaded templates.

//! A render's state as a filter, a test or an object sees it: the names in
//! scope, how a value is escaped, and the fuel, with the ways to spend it.

use std::borrow::Cow;
use std::cell::Cell;
use std::fmt;

use crate::compiler::instructions::Instructions;
use crate::environment::Environment;
use crate::error::{Error, ErrorKind};
use crate::escaping::{AutoEscape, write_escaped};
use crate::macros::ok;
use crate::output::Output;
use crate::undefined::assert_defined;
use crate::value::{ArgType, Value};
use crate::vm::context::Context;
use crate::vm::fuel::FuelTracker;

/// A render as it goes: what a filter or an object is handed to ask the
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
            // Jinja2's default, escaped only in an `autoescape` block, unless
            // the environment says every template is HTML.
            auto_escape: Cell::new(ctx.env().auto_escape()),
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

    /// Writes a value `{{ }}` printed: Jinja2's finalization, done as the
    /// value is written rather than as a value made first -- as it displays,
    /// and HTML-escaped where an `autoescape` block or the environment asks
    /// for it.
    pub(crate) fn print(&self, value: &Value, out: &mut Output) -> Result<(), Error> {
        ok!(assert_defined(value));
        write_escaped(out, self.auto_escape(), value)
    }

    /// A value as `{{ }}` prints it, as a string.
    pub(crate) fn format(&self, value: &Value) -> Result<String, Error> {
        let mut rv = String::new();
        let mut out = Output::new(&mut rv);
        self.print(value, &mut out).map(|()| rv)
    }

    /// Spends fuel on `bytes` of text written or made.
    pub(crate) fn spend_text(&self, bytes: usize) -> Result<(), Error> {
        self.fuel_tracker.consume_text(bytes)
    }

    /// A value's text, as `{{ }}` prints it unescaped -- for an operator or a
    /// test that reads it. Text is as it is; anything else is written out,
    /// paid for in fuel.
    ///
    /// # Errors
    ///
    /// Text past 16 MiB, which a list holding one list many times over
    /// reaches long before memory runs out; and running out of fuel.
    pub(crate) fn text_of<'v>(&self, value: &'v Value) -> Result<Cow<'v, str>, Error> {
        let text = ok!(crate::bounds::text_of(value));
        if let Cow::Owned(ref made) = text {
            ok!(self.spend_text(made.len()));
        }
        Ok(text)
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

#[cfg(test)]
mod tests {
    use super::State;
    use crate::error::ErrorKind;
    use crate::value::{Kwargs, Value, from_args};

    /// The state is no value: a function is handed it beside its arguments,
    /// and a conversion of values alone -- `from_args`, as its
    /// documentation says, or a keyword argument -- refuses to make one.
    ///
    /// Technique: partition (no state given; a value in its place). Oracle:
    /// specification.
    #[test]
    fn the_state_is_refused_where_only_values_are_converted() {
        let unavailable = from_args::<(&State,)>(&[])
            .map(|_| ())
            .expect_err("no state");
        assert_eq!(unavailable.kind(), ErrorKind::InvalidOperation);
        assert_eq!(unavailable.detail(), Some("state unavailable"));
        let kwargs: Kwargs = [("state", Value::from(1))].into_iter().collect();
        let refused = kwargs
            .peek::<&State>("state")
            .map(|_| ())
            .expect_err("a value");
        assert_eq!(refused.kind(), ErrorKind::InvalidOperation);
        assert_eq!(
            refused.detail(),
            Some("cannot use state type in this position")
        );
    }
}
