// SPDX-License-Identifier: Apache-2.0
//
// From MiniJinja 2.24.0's `defaults` by Armin Ronacher, under the Apache
// License 2.0 (ATTRIBUTION.md); changed for atomos: Jinja2's built-ins by their
// names, those Q-127 added among them.

//! What every environment starts with: the filters and tests Jinja2 has, by
//! the names a template writes, and the globals `range`, `dict`, `namespace`,
//! `cycler` and `joiner`. Each table is built once per process and shared.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use crate::filters;
use crate::functions;
use crate::predicates;
use crate::value::{FunctionArgs, FunctionResult, Value};

/// A filter whose parameters can also be given by name, `names` in the
/// order Jinja2 declares them.
fn named<F, Rv, Args>(names: &'static [&'static str], f: F) -> Value
where
    F: functions::Function<Rv, Args>,
    Rv: FunctionResult,
    Args: for<'a> FunctionArgs<'a>,
{
    functions::BoxedFunction::named(names, functions::BoxedFunction::new(f)).to_value()
}

fn build_builtin_filters() -> BTreeMap<Cow<'static, str>, Value> {
    let escape = Value::from_function(filters::escape);
    let length = Value::from_function(filters::length);
    let default = named(&["default_value", "boolean"], filters::default);
    [
        ("safe", Value::from_function(filters::safe)),
        ("escape", escape.clone()),
        ("e", escape),
        ("lower", Value::from_function(filters::lower)),
        ("upper", Value::from_function(filters::upper)),
        ("title", Value::from_function(filters::title)),
        ("capitalize", Value::from_function(filters::capitalize)),
        ("replace", named(&["old", "new", "count"], filters::replace)),
        ("length", length.clone()),
        ("count", length),
        (
            "dictsort",
            named(&["case_sensitive", "by", "reverse"], filters::dictsort),
        ),
        ("items", Value::from_function(filters::items)),
        ("reverse", Value::from_function(filters::reverse)),
        ("trim", named(&["chars"], filters::trim)),
        ("join", named(&["d", "attribute"], filters::join)),
        ("split", named(&["sep", "maxsplit"], filters::split)),
        ("lines", Value::from_function(filters::lines)),
        ("default", default.clone()),
        ("d", default),
        ("round", named(&["precision", "method"], filters::round)),
        ("abs", Value::from_function(filters::abs)),
        ("int", named(&["default", "base"], filters::int)),
        ("float", named(&["default"], filters::float)),
        ("attr", named(&["name"], filters::attr)),
        ("first", Value::from_function(filters::first)),
        ("last", Value::from_function(filters::last)),
        ("min", named(&["case_sensitive", "attribute"], filters::min)),
        ("max", named(&["case_sensitive", "attribute"], filters::max)),
        (
            "sort",
            named(&["reverse", "case_sensitive", "attribute"], filters::sort),
        ),
        ("list", Value::from_function(filters::list)),
        ("string", Value::from_function(filters::string)),
        ("bool", Value::from_function(filters::bool)),
        ("batch", named(&["linecount", "fill_with"], filters::batch)),
        ("slice", named(&["slices", "fill_with"], filters::slice)),
        ("sum", named(&["attribute", "start"], filters::sum)),
        (
            "indent",
            named(&["width", "first", "blank"], filters::indent),
        ),
        ("select", Value::from_function(filters::select)),
        ("reject", Value::from_function(filters::reject)),
        ("selectattr", Value::from_function(filters::selectattr)),
        ("rejectattr", Value::from_function(filters::rejectattr)),
        ("map", Value::from_function(filters::map)),
        (
            "groupby",
            named(
                &["attribute", "default", "case_sensitive"],
                filters::groupby,
            ),
        ),
        (
            "unique",
            named(&["case_sensitive", "attribute"], filters::unique),
        ),
        ("chain", Value::from_function(filters::chain)),
        ("zip", Value::from_function(filters::zip)),
        ("format", Value::from_function(filters::format)),
        ("center", named(&["width"], filters::center)),
        (
            "truncate",
            named(&["length", "killwords", "end", "leeway"], filters::truncate),
        ),
        (
            "wordwrap",
            named(
                &[
                    "width",
                    "break_long_words",
                    "wrapstring",
                    "break_on_hyphens",
                ],
                filters::wordwrap,
            ),
        ),
        ("wordcount", Value::from_function(filters::wordcount)),
        ("urlencode", Value::from_function(filters::urlencode)),
        (
            "filesizeformat",
            named(&["binary"], filters::filesizeformat),
        ),
        ("striptags", Value::from_function(filters::striptags)),
        ("xmlattr", named(&["autospace"], filters::xmlattr)),
        ("forceescape", Value::from_function(filters::forceescape)),
        ("tojson", named(&["indent"], filters::tojson)),
    ]
    .into_iter()
    .map(|(name, filter)| (Cow::Borrowed(name), filter))
    .collect()
}

/// Jinja2's filters by the names a template writes, built once and shared by
/// every environment.
pub(crate) fn get_builtin_filters() -> Arc<BTreeMap<Cow<'static, str>, Value>> {
    static FILTERS: OnceLock<Arc<BTreeMap<Cow<'static, str>, Value>>> = OnceLock::new();
    FILTERS
        .get_or_init(|| Arc::new(build_builtin_filters()))
        .clone()
}

fn build_builtin_tests() -> BTreeMap<Cow<'static, str>, Value> {
    let mut rv = BTreeMap::new();
    rv.insert(
        "undefined".into(),
        Value::from_function(predicates::is_undefined),
    );
    rv.insert(
        "defined".into(),
        Value::from_function(predicates::is_defined),
    );
    rv.insert("none".into(), Value::from_function(predicates::is_none));
    let is_safe = Value::from_function(predicates::is_safe);
    rv.insert("safe".into(), is_safe.clone());
    rv.insert("escaped".into(), is_safe);
    {
        rv.insert(
            "boolean".into(),
            Value::from_function(predicates::is_boolean),
        );
        rv.insert("odd".into(), Value::from_function(predicates::is_odd));
        rv.insert("even".into(), Value::from_function(predicates::is_even));
        rv.insert(
            "divisibleby".into(),
            Value::from_function(predicates::is_divisibleby),
        );
        rv.insert("number".into(), Value::from_function(predicates::is_number));
        rv.insert(
            "integer".into(),
            Value::from_function(predicates::is_integer),
        );
        rv.insert("int".into(), Value::from_function(predicates::is_integer));
        rv.insert("float".into(), Value::from_function(predicates::is_float));
        rv.insert("string".into(), Value::from_function(predicates::is_string));
        rv.insert(
            "sequence".into(),
            Value::from_function(predicates::is_sequence),
        );
        rv.insert(
            "iterable".into(),
            Value::from_function(predicates::is_iterable),
        );
        rv.insert(
            "mapping".into(),
            Value::from_function(predicates::is_mapping),
        );
        rv.insert(
            "startingwith".into(),
            Value::from_function(predicates::is_startingwith),
        );
        rv.insert(
            "endingwith".into(),
            Value::from_function(predicates::is_endingwith),
        );
        rv.insert("lower".into(), Value::from_function(predicates::is_lower));
        rv.insert("upper".into(), Value::from_function(predicates::is_upper));
        rv.insert("sameas".into(), Value::from_function(predicates::is_sameas));
        rv.insert(
            "callable".into(),
            Value::from_function(predicates::is_callable),
        );

        // operators, each under its names
        for (names, test) in [
            (
                ["eq", "equalto", "=="].as_slice(),
                Value::from_function(predicates::is_eq),
            ),
            (
                ["ne", "!="].as_slice(),
                Value::from_function(predicates::is_ne),
            ),
            (
                ["lt", "lessthan", "<"].as_slice(),
                Value::from_function(predicates::is_lt),
            ),
            (
                ["le", "<="].as_slice(),
                Value::from_function(predicates::is_le),
            ),
            (
                ["gt", "greaterthan", ">"].as_slice(),
                Value::from_function(predicates::is_gt),
            ),
            (
                ["ge", ">="].as_slice(),
                Value::from_function(predicates::is_ge),
            ),
        ] {
            for name in names {
                rv.insert((*name).into(), test.clone());
            }
        }
        rv.insert("in".into(), Value::from_function(predicates::is_in));
        rv.insert("true".into(), Value::from_function(predicates::is_true));
        rv.insert("false".into(), Value::from_function(predicates::is_false));
        rv.insert("filter".into(), Value::from_function(predicates::is_filter));
        rv.insert("test".into(), Value::from_function(predicates::is_test));
    }
    rv
}

/// Jinja2's tests by the names a template writes after `is`, built once and
/// shared by every environment.
pub(crate) fn get_builtin_tests() -> Arc<BTreeMap<Cow<'static, str>, Value>> {
    static TESTS: OnceLock<Arc<BTreeMap<Cow<'static, str>, Value>>> = OnceLock::new();
    TESTS
        .get_or_init(|| Arc::new(build_builtin_tests()))
        .clone()
}

fn build_globals() -> BTreeMap<Cow<'static, str>, Value> {
    let mut rv = BTreeMap::new();
    {
        use crate::functions::{self, BoxedFunction};
        rv.insert(
            "range".into(),
            BoxedFunction::new(functions::range).to_value(),
        );
        rv.insert(
            "dict".into(),
            BoxedFunction::new(functions::dict).to_value(),
        );
        rv.insert(
            "namespace".into(),
            BoxedFunction::new(functions::namespace).to_value(),
        );
        rv.insert(
            "cycler".into(),
            BoxedFunction::new(functions::cycler).to_value(),
        );
        rv.insert(
            "joiner".into(),
            BoxedFunction::new(functions::joiner).to_value(),
        );
    }

    rv
}

/// The functions every template can call -- `range`, `dict`, `namespace`,
/// `cycler`, `joiner` -- built once and shared by every environment.
pub(crate) fn get_globals() -> Arc<BTreeMap<Cow<'static, str>, Value>> {
    static GLOBALS: OnceLock<Arc<BTreeMap<Cow<'static, str>, Value>>> = OnceLock::new();
    GLOBALS.get_or_init(|| Arc::new(build_globals())).clone()
}
