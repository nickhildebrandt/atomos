// SPDX-License-Identifier: Apache-2.0
//
// From MiniJinja 2.24.0's `environment` by Armin Ronacher, under the Apache
// License 2.0 (ATTRIBUTION.md); changed for atomos: no loader, no debug mode
// and no second syntax.

//! The environment: the filters, tests and globals a template can use, the
//! fuel a render has and the formatter that writes a value, set once and
//! holding for every template compiled against it.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use crate::defaults;
use crate::error::Error;
use crate::escaping::{AutoEscape, write_escaped};
use crate::macros::ok;
use crate::output::Output;
use crate::template::{CompiledTemplate, Template};
use crate::undefined::assert_defined;
use crate::value::Value;
use crate::vm::State;

type FormatterFunc = dyn Fn(&mut Output, &State, &Value) -> Result<(), Error> + Sync + Send;

/// The fuel a render has unless [`Environment::set_fuel`] says otherwise:
/// the bound atomos renders with -- far past any file it renders, where a
/// loop over ten thousand hosts is a few hundred thousand, and far short of
/// a loop over a billion items, or a wait.
pub const DEFAULT_FUEL: u64 = 50_000_000;

/// How templates are compiled and rendered: the filters, tests and globals
/// they can use, and the settings that hold for every one of them.
///
/// It holds no templates. [`template_from_named_str`](Self::template_from_named_str)
/// compiles one against it, and the template borrows its source and the
/// environment for as long as it lives.
#[derive(Clone)]
pub struct Environment<'source> {
    filters: Arc<BTreeMap<Cow<'source, str>, Value>>,
    tests: Arc<BTreeMap<Cow<'source, str>, Value>>,
    globals: Arc<BTreeMap<Cow<'source, str>, Value>>,
    /// How a printed value is written, where not as it displays.
    formatter: Option<Arc<FormatterFunc>>,
    fuel: u64,
    /// How a template is escaped where no `autoescape` block says
    /// otherwise.
    auto_escape: AutoEscape,
}

impl Default for Environment<'_> {
    fn default() -> Self {
        Environment::new()
    }
}

impl fmt::Debug for Environment<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Environment")
            .field("globals", &self.globals)
            .field("tests", &BTreeMapKeysDebug(&self.tests))
            .field("filters", &BTreeMapKeysDebug(&self.filters))
            .finish()
    }
}

impl<'source> Environment<'source> {
    /// An environment with Jinja2's filters, tests and globals, set up the
    /// way atomos renders: nothing is escaped outside an `autoescape` block,
    /// as in Jinja2, unless [`set_html_escaped`](Self::set_html_escaped)
    /// says every template is HTML; a name nobody set is refused where it is used, as
    /// Jinja2's `StrictUndefined` has it; the final line break is kept, as
    /// Jinja2's `keep_trailing_newline` -- a configuration file without one
    /// is a file some parsers read and others do not; and the work is
    /// bounded ([`set_fuel`](Self::set_fuel)).
    #[must_use]
    pub fn new() -> Environment<'source> {
        Environment {
            filters: defaults::get_builtin_filters(),
            tests: defaults::get_builtin_tests(),
            globals: defaults::get_globals(),
            formatter: None,
            fuel: DEFAULT_FUEL,
            auto_escape: AutoEscape::None,
        }
    }

    /// Every template compiled against this environment is HTML: a value
    /// printed with `{{ }}` is escaped wherever it is, as Jinja2's
    /// `Environment(autoescape=True)` has it, text marked safe alone written
    /// as it is. An `{% autoescape false %}` block still turns it off within
    /// itself. A template of HTML is escaped by where it is rendered, never
    /// by whether its author remembered a block.
    pub fn set_html_escaped(&mut self) {
        self.auto_escape = AutoEscape::Html;
    }

    /// How a template is escaped where no `autoescape` block says otherwise.
    pub(crate) fn auto_escape(&self) -> AutoEscape {
        self.auto_escape
    }

    /// Compiles `source` as the template `name`, which errors name as theirs.
    ///
    /// # Errors
    ///
    /// The template's syntax error, at its line; or a source past 16 MiB.
    pub fn template_from_named_str(
        &self,
        name: &'source str,
        source: &'source str,
    ) -> Result<Template<'_, 'source>, Error> {
        Ok(Template::new(self, CompiledTemplate::new(name, source)?))
    }

    /// How a value printed with `{{ }}` is written: by default as it displays,
    /// and HTML-escaped inside an `{% autoescape true %}` block. A formatter
    /// set here writes every value itself, and escapes nothing it does not
    /// escape itself.
    pub fn set_formatter<F>(&mut self, f: F)
    where
        F: Fn(&mut Output, &State, &Value) -> Result<(), Error> + 'static + Sync + Send,
    {
        self.formatter = Some(Arc::new(f));
    }

    /// How much work a render may do, in fuel: most instructions cost one,
    /// and a filter that builds many items at once pays one for each. A
    /// render that runs out stops with [`ErrorKind::OutOfFuel`](crate::ErrorKind::OutOfFuel). Fifty million
    /// unless set: a bound nobody has to remember to set (CONTRIBUTING §12).
    pub fn set_fuel(&mut self, fuel: u64) {
        self.fuel = fuel;
    }

    /// The fuel each render has.
    pub(crate) fn fuel(&self) -> u64 {
        self.fuel
    }

    /// Adds a filter under `name`: `{{ value|name }}` is `f(value)`.
    ///
    /// A filter of the value alone, which is all this project's templates
    /// add; the built-in filters take arguments as well.
    pub fn add_filter<F>(&mut self, name: &'source str, f: F)
    where
        F: Fn(Value) -> Value + Send + Sync + 'static,
    {
        Arc::make_mut(&mut self.filters).insert(Cow::Borrowed(name), Value::from_function(f));
    }

    /// Looks up a global.
    pub(crate) fn get_global(&self, name: &str) -> Option<Value> {
        self.globals.get(name).cloned()
    }

    /// Looks up a filter.
    pub(crate) fn get_filter(&self, name: &str) -> Option<&Value> {
        self.filters.get(name)
    }

    /// Looks up a test function.
    pub(crate) fn get_test(&self, name: &str) -> Option<&Value> {
        self.tests.get(name)
    }

    /// Writes a value `{{ }}` printed: Jinja2's finalization, done as the
    /// value is written rather than as a value made first.
    pub(crate) fn format(
        &self,
        value: &Value,
        state: &State,
        out: &mut Output,
    ) -> Result<(), Error> {
        ok!(assert_defined(value));
        match self.formatter {
            None => write_escaped(out, state.auto_escape(), value),
            Some(ref formatter) => formatter(out, state, value),
        }
    }
}

/// A table's keys alone, in its debug form: what an environment's filters
/// and tests are called says enough, and their values are functions.
struct BTreeMapKeysDebug<'a, K: fmt::Debug, V>(&'a BTreeMap<K, V>);

impl<K: fmt::Debug, V> fmt::Debug for BTreeMapKeysDebug<'_, K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.0.iter().map(|x| x.0)).finish()
    }
}
