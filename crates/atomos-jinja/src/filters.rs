// SPDX-License-Identifier: Apache-2.0
//
// From MiniJinja 2.24.0 by Armin Ronacher, under the Apache License 2.0, and
// changed for atomos as docs/decisions/0030-the-template-engine-is-ours.md
// records.

//! The built-in filters: Jinja2's, written `value|name(arguments)`.
//!
//! Each is a function the environment holds under its name
//! ([`defaults`](crate::defaults) says which name is which); the engine
//! turns a template's arguments into the function's parameters, and a value
//! of the wrong kind into an error before the function is called.
//!
//! Where a filter makes text from text, it keeps the input's safety: a safe
//! string stays safe, so that escaping it again does not double it.
use crate::Output;
use crate::error::Error;
use crate::utils::{AutoEscape, write_escaped};
use crate::value::Value;
use crate::vm::State;

/// Marks a value as safe.  This converts it into a string.
///
/// When a value is marked as safe, no further auto escaping will take place.
pub(crate) fn safe(v: String) -> Value {
    Value::from_safe_string(v)
}

/// Escapes a value for HTML, as Jinja2's `|escape` and `|e` do whatever the
/// template's own escaping: a safe value as it is, anything else as text.
pub(crate) fn escape(v: &Value) -> Result<Value, Error> {
    ok!(crate::utils::assert_defined(v));
    escape_html(v)
}

/// A value escaped for HTML -- a safe one as it is -- for the filters that
/// escape what they take.
pub(crate) fn escape_html(v: &Value) -> Result<Value, Error> {
    if v.is_safe() {
        return Ok(v.clone());
    }
    let mut rv = String::with_capacity(v.as_str().map_or(0, str::len));
    let mut out = Output::new(&mut rv);
    ok!(write_escaped(&mut out, AutoEscape::Html, v));
    Ok(Value::from_safe_string(rv))
}

#[allow(clippy::needless_pass_by_value)] // arguments arrive as values: `Kwargs`, `Rest` and `StringInput` have no borrowed form
mod builtins {
    use super::{AutoEscape, Error, State, Value, escape_html};

    use crate::error::ErrorKind;
    use crate::numeric;
    use crate::printf::{self, Conversion};
    use crate::utils::{
        MAX_ITEMS, MAX_TEXT, collect_bounded, push_bounded, splitn_whitespace, text_of, too_long,
        too_many,
    };
    use crate::value::merge_object::{MergeDict, MergeSeq};
    use crate::value::ops::{self, LenIterWrap, as_f64};
    use crate::value::{
        Enumerator, Given, Kwargs, Object, ObjectRepr, Rest, StringInput, ValueKind, ValueRepr,
        assert_sortable, assert_sortable_as_lists,
    };
    use crate::vm::fuel;
    use std::borrow::Cow;
    use std::cmp::Ordering;
    use std::sync::Arc;

    /// Converts a value to uppercase.
    ///
    /// ```jinja
    /// <h1>{{ chapter.title|upper }}</h1>
    /// ```
    pub(crate) fn upper(value: StringInput<'_>) -> Value {
        let output = value.as_str().to_uppercase();
        value.preserve_safety(output)
    }

    /// Converts a value to lowercase.
    ///
    /// ```jinja
    /// <h1>{{ chapter.title|lower }}</h1>
    /// ```
    pub(crate) fn lower(value: StringInput<'_>) -> Value {
        let output = value.as_str().to_lowercase();
        value.preserve_safety(output)
    }

    /// Converts a value to title case, as Jinja2 does: a word begins after
    /// whitespace, `-`, `(`, `{`, `[` or `<`, and its first character is
    /// upper case and the rest lower. An apostrophe begins nothing:
    /// `they're` is `They're`.
    ///
    /// ```jinja
    /// <title>{{ title|title }}</title>
    /// ```
    pub(crate) fn title(v: Cow<'_, str>) -> String {
        let mut rv = String::with_capacity(v.len());
        let mut begins = true;
        for c in v.chars() {
            if c.is_whitespace() || matches!(c, '-' | '(' | '{' | '[' | '<') {
                rv.push(c);
                begins = true;
            } else if begins {
                rv.extend(c.to_uppercase());
                begins = false;
            } else {
                rv.extend(c.to_lowercase());
            }
        }
        rv
    }

    /// The text in lower case but for its first character, in title case:
    /// Python's `str.capitalize`.
    ///
    /// ```jinja
    /// <h1>{{ chapter.title|capitalize }}</h1>
    /// ```
    pub(crate) fn capitalize(value: StringInput<'_>) -> Value {
        let text = value.as_str();
        let output = match text.chars().next() {
            None => String::new(),
            // The rest lowercased as part of the whole, which a final sigma
            // needs: a capital sigma at a word's end lowers to the final
            // form, U+03C2, not to U+03C3.
            Some(first) => {
                let lower = text.to_lowercase();
                let rest = &lower[first.to_lowercase().map(char::len_utf8).sum::<usize>()..];
                crate::case::titlecase(first) + rest
            }
        };
        value.preserve_safety(output)
    }

    /// Replaces each `old` in the text with `new` -- or only the first `count`
    /// of them, as Python's `str.replace` does.
    ///
    /// ```jinja
    /// {{ "Hello World"|replace("Hello", "Goodbye") }}
    ///   -> Goodbye World
    /// {{ "aaa"|replace("a", "b", 2) }}
    ///   -> bba
    /// ```
    pub(crate) fn replace(
        state: &State,
        value: StringInput<'_>,
        old: StringInput<'_>,
        new: StringInput<'_>,
        count: Option<i64>,
    ) -> Result<Value, Error> {
        let safety_aware = !matches!(state.auto_escape(), AutoEscape::None)
            && (value.is_safe() || old.is_safe() || new.is_safe());
        // A negative count, as no count, is every one.
        let count = count.and_then(|count| usize::try_from(count).ok());
        // How long the result can be, known before it is made.
        let fits = |text: &str, old: &str, new: &str| {
            let found = if old.is_empty() {
                text.chars().count() + 1
            } else {
                text.matches(old).count()
            };
            count
                .map_or(found, |count| count.min(found))
                .checked_mul(new.len())
                .and_then(|added| added.checked_add(text.len()))
                .filter(|&len| len <= MAX_TEXT)
                .map(drop)
                .ok_or_else(too_long)
        };
        let replaced = |text: &str, new: &str| match count {
            Some(count) => text.replacen(old.as_str(), new, count),
            None => text.replace(old.as_str(), new),
        };
        // Where any of the three is safe, the result is too, and each that
        // is not is escaped first, `old` among them: MarkupSafe's `replace`.
        if safety_aware {
            let old = ok!(old.format());
            let (text, new) = (ok!(value.format()), ok!(new.format()));
            ok!(fits(&text, &old, &new));
            let replaced = |text: &str, new: &str| match count {
                Some(count) => text.replacen(&*old, new, count),
                None => text.replace(&*old, new),
            };
            Ok(Value::from_safe_string(replaced(&text, &new)))
        } else {
            ok!(fits(value.as_str(), old.as_str(), new.as_str()));
            Ok(Value::from(replaced(value.as_str(), new.as_str())))
        }
    }

    /// Returns the "length" of the value
    ///
    /// By default this filter is also registered under the alias `count`.
    ///
    /// ```jinja
    /// <p>Search results: {{ results|length }}
    /// ```
    pub(crate) fn length(v: &Value) -> Result<usize, Error> {
        ok!(crate::utils::assert_defined(v));
        // The silent undefined is Jinja2's lenient one, which has none.
        if v.is_undefined() {
            return Ok(0);
        }
        v.len().ok_or_else(|| {
            Error::new(
                ErrorKind::InvalidOperation,
                format!("cannot calculate length of value of type {}", v.kind()),
            )
        })
    }

    /// What an item sorts by, as Jinja2's `ignore_case` makes it: text
    /// lowered unless `case_sensitive` -- whole text only, not text inside a
    /// list -- and anything else as it is. Lowered once for each item, as
    /// Python's key is, and paid for: not again at every comparison.
    fn lowered(key: Value, case_sensitive: bool) -> Value {
        match key.as_str() {
            Some(text) if !case_sensitive => {
                fuel::read(text.len());
                Value::from(text.to_lowercase())
            }
            _ => key,
        }
    }

    /// Two sort keys in order, backwards with `reverse`.
    fn ordered(a: &Value, b: &Value, reverse: bool) -> Ordering {
        let ordering = a.cmp(b);
        if reverse {
            ordering.reverse()
        } else {
            ordering
        }
    }

    /// Sorts a mapping's pairs and yields them as `(key, value)`: by the key,
    /// or `by="value"`; case-insensitively unless `case_sensitive`; backwards
    /// with `reverse` -- Jinja2's `dictsort(case_sensitive, by, reverse)`.
    ///
    /// ```jinja
    /// {% for key, value in mapping|dictsort %}
    ///   {{ key }}: {{ value }}
    /// {% endfor %}
    /// ```
    pub(crate) fn dictsort(
        v: &Value,
        case_sensitive: Option<bool>,
        by: Option<Cow<'_, str>>,
        reverse: Option<bool>,
    ) -> Result<Value, Error> {
        if v.kind() != ValueKind::Map {
            return Err(Error::new(
                ErrorKind::InvalidOperation,
                "cannot convert value into pair list",
            ));
        }
        let by_value = match by.as_deref() {
            None | Some("key") => false,
            Some("value") => true,
            Some(_) => {
                return Err(Error::new(
                    ErrorKind::InvalidOperation,
                    "dictsort sorts by either \"key\" or \"value\"",
                ));
            }
        };
        let case_sensitive = case_sensitive.unwrap_or(false);
        let reverse = reverse.unwrap_or(false);
        // A table is an object, which gives its pairs.
        let rv: Vec<_> = v
            .as_object()
            .and_then(crate::value::DynObject::try_iter_pairs)
            .into_iter()
            .flatten()
            .collect();
        let mut keyed: Vec<(Value, (Value, Value))> = rv
            .into_iter()
            .map(|pair| {
                let key = if by_value { &pair.1 } else { &pair.0 };
                (lowered(key.clone(), case_sensitive), pair)
            })
            .collect();
        ok!(assert_sortable(keyed.iter().map(|(key, _)| key)));
        keyed.sort_by(|(a, _), (b, _)| ordered(a, b, reverse));
        Ok(keyed
            .into_iter()
            .map(|(_, (k, v))| Value::from([k, v]))
            .collect())
    }

    /// Returns an iterable of pairs (items) from a mapping.
    ///
    /// This can be used to iterate over keys and values of a mapping at
    /// once, in the order the mapping has: a table a template builds is held
    /// sorted by key, so that two renders are the same text.
    ///
    /// ```jinja
    /// <dl>
    /// {% for key, value in my_dict|items %}
    ///   <dt>{{ key }}
    ///   <dd>{{ value }}
    /// {% endfor %}
    /// </dl>
    /// ```
    pub(crate) fn items(v: &Value) -> Result<Value, Error> {
        ok!(crate::utils::assert_defined(v));
        if v.is_undefined() {
            return Ok(Value::from(Vec::<Value>::new()));
        }
        // A table is an object, which gives its pairs: as a list of them,
        // where Jinja2 has a generator.
        if v.kind() == ValueKind::Map {
            Ok(Value::from(
                v.as_object()
                    .and_then(crate::value::DynObject::try_iter_pairs)
                    .into_iter()
                    .flatten()
                    .map(|(key, value)| Value::from([key, value]))
                    .collect::<Vec<_>>(),
            ))
        } else {
            Err(Error::new(
                ErrorKind::InvalidOperation,
                "cannot convert value into pairs",
            ))
        }
    }

    /// Reverses an iterable or string
    ///
    /// ```jinja
    /// {% for user in users|reverse %}
    ///   <li>{{ user.name }}
    /// {% endfor %}
    /// ```
    pub(crate) fn reverse(value: &Value) -> Result<Value, Error> {
        if value.kind() == ValueKind::String
            && let Some(string) = value.as_str()
        {
            let output = string.chars().rev().collect::<String>();
            if value.is_safe() {
                Ok(Value::from_safe_string(output))
            } else {
                Ok(Value::from(output))
            }
        } else {
            value.reverse()
        }
    }

    /// Trims a string.
    ///
    /// By default, it trims leading and trailing whitespaces:
    ///
    /// ```jinja
    /// {{ "  non-space characters  " | trim }} -> "non-space characters"
    /// ```
    ///
    /// You can also remove a character sequence.  All the prefixes and suffixes
    /// matching the sequence are removed:
    ///
    /// ```jinja
    /// {{ "1212foo12bar1212" | trim("12") }} -> "foo12bar"
    /// ```
    pub(crate) fn trim(value: StringInput<'_>, chars: Option<Cow<'_, str>>) -> Value {
        let output = match chars {
            Some(chars) => {
                let chars = chars.chars().collect::<Vec<_>>();
                value.as_str().trim_matches(&chars[..]).to_string()
            }
            None => value.as_str().trim().to_string(),
        };
        value.preserve_safety(output)
    }

    /// Joins the items with `d` between them, or an attribute of each with
    /// `attribute` -- Jinja2's `join(d, attribute)`.
    ///
    /// ```jinja
    /// {{ [1, 2, 3]|join('|') }} -> 1|2|3
    /// {{ users|join(', ', attribute='username') }}
    /// ```
    pub(crate) fn join(
        state: &State,
        value: &Value,
        joiner: Option<StringInput<'_>>,
        attribute: Option<Cow<'_, str>>,
    ) -> Result<Value, Error> {
        fn join_plain(iter: impl Iterator<Item = Value>, joiner: &str) -> Result<String, Error> {
            let mut output = String::new();
            for (idx, item) in iter.enumerate() {
                if idx > 0 {
                    ok!(push_bounded(&mut output, joiner));
                }
                ok!(push_bounded(&mut output, &ok!(text_of(&item))));
            }
            Ok(output)
        }

        fn join_safe(
            state: &State,
            iter: impl Iterator<Item = Value>,
            joiner: &str,
        ) -> Result<String, Error> {
            let mut output = String::new();
            for (idx, item) in iter.enumerate() {
                if idx > 0 {
                    ok!(push_bounded(&mut output, joiner));
                }
                match item.as_str() {
                    Some(safe) if item.is_safe() => ok!(push_bounded(&mut output, safe)),
                    _ => ok!(push_bounded(&mut output, &ok!(state.format(&item)))),
                }
            }
            Ok(output)
        }

        let joiner_str = joiner.as_ref().map(StringInput::as_str).unwrap_or_default();
        ok!(crate::utils::assert_defined(value));
        let iter = ok!(crate::utils::try_iter(value)
            .map_err(|err| {
                Error::new(
                    ErrorKind::InvalidOperation,
                    format!("cannot join value of type {}", value.kind()),
                )
                .with_source(err)
            })
            .and_then(crate::utils::collect_bounded));
        let items: Vec<Value> = match attribute.as_deref() {
            Some(attribute) => ok!(iter
                .into_iter()
                .map(|item| {
                    let value = item.get_path_or_default(attribute, &Value::UNDEFINED);
                    crate::utils::assert_defined(&value).map(|()| value)
                })
                .collect()),
            None => iter,
        };

        if matches!(state.auto_escape(), AutoEscape::None) {
            return join_plain(items.into_iter(), joiner_str).map(Value::from);
        }

        if joiner.as_ref().is_some_and(StringInput::is_safe) {
            return Ok(Value::from_safe_string(ok!(join_safe(
                state,
                items.into_iter(),
                joiner_str
            ))));
        }

        // A plain joiner only becomes safe if at least one item is safe.
        if items.iter().any(Value::is_safe) {
            let joiner = match joiner.as_ref() {
                Some(joiner) => ok!(joiner.format()),
                None => Cow::Borrowed(""),
            };
            Ok(Value::from_safe_string(ok!(join_safe(
                state,
                items.into_iter(),
                &joiner
            ))))
        } else {
            join_plain(items.into_iter(), joiner_str).map(Value::from)
        }
    }

    /// Split a string into its substrings, using `split` as the separator string.
    ///
    /// If `split` is not provided or `none` the string is split at all whitespace
    /// characters and multiple spaces and empty strings will be removed from the
    /// result.
    ///
    /// The `maxsplits` parameter defines the maximum number of splits
    /// (starting from the left).  Note that this follows Python conventions
    /// rather than Rust ones so `1` means one split and two resulting items.
    ///
    /// ```jinja
    /// {{ "hello world"|split }}
    ///     -> ["hello", "world"]
    ///
    /// {{ "c,s,v"|split(",") }}
    ///     -> ["c", "s", "v"]
    /// ```
    pub(crate) fn split(
        value: &Value,
        split: Option<Arc<str>>,
        maxsplits: Option<i64>,
    ) -> Result<Value, Error> {
        let string = Arc::<str>::try_from(value.clone())?;
        // Python splits at most `maxsplit` times, into one piece more; a negative
        // `maxsplit` is no limit.
        let maxsplits = maxsplits
            .and_then(|x| usize::try_from(x).ok())
            .map(|x| x.saturating_add(1));
        let preserve_safety = value.kind() == ValueKind::String && value.is_safe();
        let wrap = |item: &str| {
            if preserve_safety {
                Value::from_safe_string(item.to_string())
            } else {
                Value::from(item)
            }
        };

        // Materialize into a sequence (like `lines`) so negative indexing and
        // slicing work, e.g. `("1.2.3"|split("."))[-1]`.
        let pieces = match (split, maxsplits) {
            (None, None) => collect_bounded(string.split_whitespace().map(wrap)),
            (Some(sep), None) => collect_bounded(string.split(sep.as_ref()).map(wrap)),
            (None, Some(n)) => collect_bounded(splitn_whitespace(&string, n).map(wrap)),
            (Some(sep), Some(n)) => collect_bounded(string.splitn(n, sep.as_ref()).map(wrap)),
        };
        pieces.map(Value::from)
    }

    /// Splits a string into lines.
    ///
    /// The newline character is removed in the process and not retained.  This
    /// function supports both Windows and UNIX style newlines.
    ///
    /// ```jinja
    /// {{ "foo\nbar\nbaz"|lines }}
    ///     -> ["foo", "bar", "baz"]
    /// ```
    pub(crate) fn lines(value: &Value) -> Result<Value, Error> {
        let string = Arc::<str>::try_from(value.clone())?;
        let preserve_safety = value.kind() == ValueKind::String && value.is_safe();
        collect_bounded(string.lines().map(|line| {
            if preserve_safety {
                Value::from_safe_string(line.to_string())
            } else {
                Value::from(line)
            }
        }))
        .map(Value::from)
    }

    /// The value -- or `default_value` where it is undefined, or, with
    /// `boolean`, where it is false: Jinja2's `default(default_value, boolean)`.
    ///
    /// ```jinja
    /// {{ my_variable|default('my_variable was not defined') }}
    /// {{ ''|default('the string was empty', true) }}
    /// ```
    pub(crate) fn default(
        value: &Value,
        default_value: Given,
        boolean: Option<Value>,
    ) -> Result<Value, Error> {
        let boolean = match boolean {
            Some(boolean) => ok!(crate::utils::is_true(&boolean)),
            None => false,
        };
        Ok(if value.is_undefined() || (boolean && !value.is_true()) {
            default_value.0.unwrap_or_else(|| Value::from(""))
        } else {
            value.clone()
        })
    }

    /// Returns the absolute value of a number.
    ///
    /// ```jinja
    /// |a - b| = {{ (a - b)|abs }}
    ///   -> |2 - 4| = 2
    /// ```
    pub(crate) fn abs(value: Value) -> Result<Value, Error> {
        match value.0 {
            ValueRepr::U64(_) | ValueRepr::U128(_) => Ok(value),
            ValueRepr::Bool(x) => Ok(Value::from(i64::from(x))),
            ValueRepr::I64(x) => match x.checked_abs() {
                Some(rv) => Ok(Value::from(rv)),
                None => Ok(Value::from(i128::from(x).abs())), // this cannot overflow
            },
            ValueRepr::I128(x) => {
                x.0.checked_abs()
                    .map(Value::from)
                    .ok_or_else(|| Error::new(ErrorKind::InvalidOperation, "overflow on abs"))
            }
            ValueRepr::F64(x) => Ok(Value::from(x.abs())),
            _ => Err(Error::new(
                ErrorKind::InvalidOperation,
                "cannot get absolute value",
            )),
        }
    }

    /// The items of `value`, which a filter goes through: refused where
    /// undefined, and past the most a list the engine makes holds -- a long
    /// text gone through character by character among them.
    fn gone_through(value: &Value) -> Result<Vec<Value>, Error> {
        crate::utils::try_iter(value).and_then(crate::utils::collect_bounded)
    }

    /// Refuses undefined, the silent one too: Python's `int()`, `float()` and
    /// `+` fail on Jinja2's lenient `Undefined` as on its strict one.
    fn refuse_undefined(value: &Value) -> Result<(), Error> {
        if value.is_undefined() {
            Err(Error::from(ErrorKind::UndefinedError))
        } else {
            Ok(())
        }
    }

    /// A float as the integer Python's `int()` makes it: rounded toward
    /// nought. Infinity is refused, as Python refuses it; NaN, which Python
    /// refuses with the error Jinja2 catches, is `fallback`.
    fn float_to_int(x: f64, fallback: impl Fn() -> Value) -> Result<Value, Error> {
        if x.is_nan() {
            return Ok(fallback());
        }
        numeric::truncate(x).map(Value::from).ok_or_else(|| {
            let what = if x.is_infinite() {
                "an infinite float"
            } else {
                "a float outside -2**127 to 2**127-1"
            };
            Error::new(
                ErrorKind::InvalidOperation,
                format!("cannot convert {what} to an integer"),
            )
        })
    }

    /// Text as Python's `int(text, base)` reads it -- or, failing that, as the
    /// float `float(text)` reads, rounded toward nought, as Jinja2 tries
    /// next; and `fallback` where neither reads it.
    fn str_to_int(s: &str, base: u32, fallback: impl Fn() -> Value) -> Result<Value, Error> {
        if let Some(int) = numeric::parse_int(s, base) {
            return Ok(Value::from(int));
        }
        // Text that reads as an infinite float is the default, not an
        // error: Jinja2 catches what `int()` raises for it there.
        match str_to_float(s) {
            Some(x) if x.is_finite() => float_to_int(x, fallback),
            _ => Ok(fallback()),
        }
    }

    /// Text as Python's `float()` reads it.
    fn str_to_float(s: &str) -> Option<f64> {
        numeric::parse_float(s)
    }

    /// Converts a value into an integer, as Jinja2 does: text as Python's
    /// `int(text, base)` reads it, or else as the float it reads as, rounded
    /// toward nought; a float rounded toward nought; and `default` -- nought
    /// unless given -- for anything that is not a number, NaN among them.
    ///
    /// ```jinja
    /// {{ "42"|int == 42 }} -> true
    /// {{ "0x1f"|int(base=16) }} -> 31
    /// {{ "x"|int(-1) }} -> -1
    /// ```
    pub(crate) fn int(value: &Value, default: Given, base: Option<i128>) -> Result<Value, Error> {
        ok!(refuse_undefined(value));
        let fallback = || default.0.clone().unwrap_or_else(|| Value::from(0));
        // A base Python refuses is an error Jinja2 catches, and the text is
        // then read as a float: any base outside 0 and 2 to 36 is that.
        let base = u32::try_from(base.unwrap_or(10)).unwrap_or(1);
        match &value.0 {
            ValueRepr::Bool(x) => Ok(Value::from(i64::from(*x))),
            ValueRepr::U64(_) | ValueRepr::I64(_) | ValueRepr::U128(_) | ValueRepr::I128(_) => {
                Ok(value.clone())
            }
            ValueRepr::F64(v) => float_to_int(*v, fallback),
            ValueRepr::String(s, _) => str_to_int(s, base, fallback),
            ValueRepr::SmallStr(s) => str_to_int(s.as_str(), base, fallback),
            ValueRepr::Invalid(_) => value.clone().validate(),
            _ => Ok(fallback()),
        }
    }

    /// Converts a value into a float, as Python's `float()` -- or `default`,
    /// nought unless given, for anything it cannot read as one.
    ///
    /// ```jinja
    /// {{ "42.5"|float == 42.5 }} -> true
    /// ```
    pub(crate) fn float(value: &Value, default: Given) -> Result<Value, Error> {
        ok!(refuse_undefined(value));
        let fallback = || default.0.clone().unwrap_or_else(|| Value::from(0.0));
        match &value.0 {
            ValueRepr::String(s, _) => Ok(str_to_float(s).map_or_else(fallback, Value::from)),
            ValueRepr::SmallStr(s) => {
                Ok(str_to_float(s.as_str()).map_or_else(fallback, Value::from))
            }
            ValueRepr::Invalid(_) => value.clone().validate(),
            _ => Ok(as_f64(value, true).map_or_else(fallback, Value::from)),
        }
    }

    /// Adds the items up, from `start` -- nought unless given -- or an
    /// attribute of each with `attribute`, as Python's `sum` does: numbers,
    /// lists, but not text.
    ///
    /// ```jinja
    /// {{ range(10)|sum }} -> 45
    /// {{ items|sum(attribute='price') }}
    /// ```
    pub(crate) fn sum(
        values: &Value,
        attribute: Option<Cow<'_, str>>,
        start: Given,
    ) -> Result<Value, Error> {
        let mut rv = start.0.unwrap_or_else(|| Value::from(0));
        if rv.kind() == ValueKind::String {
            return Err(Error::new(
                ErrorKind::InvalidOperation,
                "sum() can't sum strings, use |join instead",
            ));
        }
        let iter = ok!(gone_through(values));
        for item in iter {
            let value = match attribute.as_deref() {
                Some(attribute) => ok!(item.get_path(attribute)),
                None => item,
            };
            if value.is_undefined() {
                // Jinja2 refuses arithmetic on an undefined value; adding it
                // as nothing would be a sum that left something out.
                return Err(Error::from(ErrorKind::UndefinedError));
            }
            rv = ok!(ops::add(&rv, &value));
        }
        Ok(rv)
    }

    /// An attribute of an object -- never an item, as Jinja2's `attr` looks
    /// up only attributes: a table's keys and a list's items are not ones,
    /// and nor is text's or a number's anything here, which has no Python
    /// methods.
    ///
    /// ```jinja
    /// {{ loop|attr('index') }}
    /// ```
    pub(crate) fn attr(value: &Value, name: &str) -> Value {
        match value.as_object() {
            Some(object) if object.repr() == ObjectRepr::Plain => object
                .get_value(&Value::from(name))
                .unwrap_or(Value::UNDEFINED),
            _ => Value::UNDEFINED,
        }
    }

    /// Rounds a number to `precision` digits after the point -- before it,
    /// where negative -- as Python's `round` does, ties to the even digit:
    /// `2.5|round` is `2.0`. `method="ceil"` or `"floor"` rounds up or down
    /// instead. An integer stays one under `"common"`.
    ///
    /// ```jinja
    /// {{ 42.55|round }} -> 43.0
    /// {{ 42.55|round(1, 'floor') }} -> 42.5
    /// ```
    pub(crate) fn round(
        value: &Value,
        precision: Option<i64>,
        method: Option<Cow<'_, str>>,
    ) -> Result<Value, Error> {
        let precision = precision.unwrap_or(0);
        let method = method.as_deref().unwrap_or("common");
        if !matches!(method, "common" | "ceil" | "floor") {
            return Err(Error::new(
                ErrorKind::InvalidOperation,
                "method must be common, ceil or floor",
            ));
        }
        if method == "common"
            && let Ok(int) = i128::try_from(value.clone())
            && value.is_integer()
        {
            return numeric::round_int(int, precision)
                .map(ops::int_as_value)
                .ok_or_else(|| {
                    Error::new(
                        ErrorKind::InvalidOperation,
                        "the rounded integer is too large",
                    )
                });
        }
        let Some(x) =
            as_f64(value, true).filter(|_| value.is_number() || value.kind() == ValueKind::Bool)
        else {
            return Err(Error::new(
                ErrorKind::InvalidOperation,
                format!("cannot round value ({})", value.kind()),
            ));
        };
        Ok(Value::from(match method {
            "common" => numeric::round(x, precision),
            "ceil" => numeric::round_with(x, precision, f64::ceil),
            _ => numeric::round_with(x, precision, f64::floor),
        }))
    }

    /// Returns the first item from an iterable.
    ///
    /// If the list is empty `undefined` is returned.
    ///
    /// ```jinja
    /// <dl>
    ///   <dt>primary email
    ///   <dd>{{ user.email_addresses|first|default('no user') }}
    /// </dl>
    /// ```
    pub(crate) fn first(value: &Value) -> Result<Value, Error> {
        if let Some(s) = value.as_str() {
            Ok(s.chars().next().map_or(Value::UNDEFINED, Value::from))
        } else if let Some(mut iter) = value
            .as_object()
            .and_then(crate::value::DynObject::try_iter)
        {
            Ok(iter.next().unwrap_or(Value::UNDEFINED))
        } else {
            Err(Error::new(
                ErrorKind::InvalidOperation,
                "cannot get first item from value",
            ))
        }
    }

    /// Returns the last item from an iterable.
    ///
    /// If the list is empty `undefined` is returned.
    ///
    /// ```jinja
    /// <h2>Most Recent Update</h2>
    /// {% with update = updates|last %}
    ///   <dl>
    ///     <dt>Location
    ///     <dd>{{ update.location }}
    ///     <dt>Status
    ///     <dd>{{ update.status }}
    ///   </dl>
    /// {% endwith %}
    /// ```
    pub(crate) fn last(value: &Value) -> Result<Value, Error> {
        if let Some(string) = value.as_str() {
            Ok(string.chars().next_back().map_or(Value::UNDEFINED, |ch| {
                if value.is_safe() {
                    Value::from_safe_string(ch.to_string())
                } else {
                    Value::from(ch)
                }
            }))
        } else if matches!(
            value.kind(),
            ValueKind::Seq | ValueKind::Iterable | ValueKind::Map
        ) {
            let rev = ok!(value.reverse());
            let mut iter = ok!(rev.try_iter());
            Ok(iter.next().unwrap_or_default())
        } else {
            Err(Error::new(
                ErrorKind::InvalidOperation,
                "cannot get last item from value",
            ))
        }
    }

    /// Returns the smallest item -- by an attribute of each with `attribute`,
    /// case-insensitively unless `case_sensitive` -- and the first of equals;
    /// undefined for nothing.
    ///
    /// ```jinja
    /// {{ [1, 2, 3, 4]|min }} -> 1
    /// ```
    pub(crate) fn min(
        value: &Value,
        case_sensitive: Option<bool>,
        attribute: Option<Cow<'_, str>>,
    ) -> Result<Value, Error> {
        extreme(value, case_sensitive, attribute.as_deref(), Ordering::Less)
    }

    /// Returns the largest item -- by an attribute of each with `attribute`,
    /// case-insensitively unless `case_sensitive` -- and the first of equals;
    /// undefined for nothing.
    ///
    /// ```jinja
    /// {{ [1, 2, 3, 4]|max }} -> 4
    /// ```
    pub(crate) fn max(
        value: &Value,
        case_sensitive: Option<bool>,
        attribute: Option<Cow<'_, str>>,
    ) -> Result<Value, Error> {
        extreme(
            value,
            case_sensitive,
            attribute.as_deref(),
            Ordering::Greater,
        )
    }

    /// The first item none of the rest is further toward `toward` than, as
    /// Python's `min` and `max` find it.
    fn extreme(
        value: &Value,
        case_sensitive: Option<bool>,
        attribute: Option<&str>,
        toward: Ordering,
    ) -> Result<Value, Error> {
        let iter = ok!(crate::utils::try_iter(value)
            .map_err(|err| {
                Error::new(ErrorKind::InvalidOperation, "cannot convert value to list")
                    .with_source(err)
            })
            .and_then(crate::utils::collect_bounded));
        let case_sensitive = case_sensitive.unwrap_or(false);
        let keyed: Vec<(Value, Value)> = iter
            .into_iter()
            .map(|item| (lowered(sort_key(&item, attribute), case_sensitive), item))
            .collect();
        ok!(assert_sortable(keyed.iter().map(|(key, _)| key)));
        let mut best: Option<(Value, Value)> = None;
        for (key, item) in keyed {
            let better = best
                .as_ref()
                .is_none_or(|(best, _)| key.cmp(best) == toward);
            if better {
                best = Some((key, item));
            }
        }
        Ok(best.map_or(Value::UNDEFINED, |(_, item)| item))
    }

    /// What an item sorts by: itself, or the attribute -- dotted for a path,
    /// comma-separated for several -- of it.
    fn sort_key(item: &Value, attribute: Option<&str>) -> Value {
        let Some(attribute) = attribute else {
            return item.clone();
        };
        let keys: Vec<&str> = attribute
            .split(',')
            .map(str::trim)
            .filter(|key| !key.is_empty())
            .collect();
        if keys.len() > 1 {
            Value::from_iter(
                keys.iter()
                    .map(|key| item.get_path_or_default(key, &Value::UNDEFINED)),
            )
        } else {
            item.get_path_or_default(
                keys.first().copied().unwrap_or(attribute),
                &Value::UNDEFINED,
            )
        }
    }

    /// Returns the items sorted: backwards with `reverse`, case-sensitively
    /// with `case_sensitive`, by an attribute of each with `attribute` --
    /// several, comma-separated. Items Python could not sort against each
    /// other are refused.
    ///
    /// ```jinja
    /// {{ [1, 3, 2, 4]|sort }} -> [1, 2, 3, 4]
    /// {{ users|sort(attribute='age,name') }}
    /// ```
    pub(crate) fn sort(
        value: &Value,
        reverse: Option<bool>,
        case_sensitive: Option<bool>,
        attribute: Option<Cow<'_, str>>,
    ) -> Result<Value, Error> {
        let iter = ok!(crate::utils::try_iter(value)
            .map_err(|err| {
                Error::new(ErrorKind::InvalidOperation, "cannot convert value to list")
                    .with_source(err)
            })
            .and_then(crate::utils::collect_bounded));
        let case_sensitive = case_sensitive.unwrap_or(false);
        let mut keyed: Vec<(Value, Value)> = iter
            .into_iter()
            .map(|item| {
                let key = sort_key(&item, attribute.as_deref());
                (lowered(key, case_sensitive), item)
            })
            .collect();
        // An item without the attribute is refused, as StrictUndefined is
        // where Jinja2 compares it.
        for (key, _) in &keyed {
            ok!(crate::utils::assert_defined(key));
        }
        ok!(assert_sortable_as_lists(keyed.iter().map(|(key, _)| key)));
        let reverse = reverse.unwrap_or(false);
        keyed.sort_by(|(a, _), (b, _)| ordered(a, b, reverse));
        Ok(Value::from(
            keyed.into_iter().map(|(_, item)| item).collect::<Vec<_>>(),
        ))
    }

    /// Converts the input value into a list.
    ///
    /// If the value is already a list, then it's returned unchanged.
    /// Applied to a map this returns the list of keys, applied to a
    /// string this returns the characters.  If the value is undefined
    /// an empty list is returned.
    pub(crate) fn list(value: &Value) -> Result<Value, Error> {
        let iter = ok!(crate::utils::try_iter(value)
            .map_err(|err| {
                Error::new(ErrorKind::InvalidOperation, "cannot convert value to list")
                    .with_source(err)
            })
            .and_then(crate::utils::collect_bounded));
        Ok(Value::from(iter))
    }

    /// Converts a value into a string if it's not one already.
    ///
    /// If the string has been marked as safe, that value is preserved.
    pub(crate) fn string(value: &Value) -> Result<Value, Error> {
        ok!(crate::utils::assert_defined(value));
        Ok(if value.kind() == ValueKind::String {
            value.clone()
        } else {
            Value::from(ok!(text_of(value)).into_owned())
        })
    }

    /// Converts the value into a boolean value.
    ///
    /// This behaves the same as the if statement does with regards to
    /// handling of boolean values.
    ///
    /// ```jinja
    /// {{ 42|bool }} -> True
    /// ```
    pub(crate) fn bool(value: &Value) -> Result<bool, Error> {
        crate::utils::is_true(value)
    }

    /// Slice an iterable and return a list of lists containing
    /// those items.
    ///
    /// Useful if you want to create a div containing three ul tags that
    /// represent columns:
    ///
    /// ```jinja
    /// <div class="columnwrapper">
    /// {% for column in items|slice(3) %}
    ///   <ul class="column-{{ loop.index }}">
    ///   {% for item in column %}
    ///     <li>{{ item }}</li>
    ///   {% endfor %}
    ///   </ul>
    /// {% endfor %}
    /// </div>
    /// ```
    ///
    /// If you pass it a second argument it is used to fill missing values on the
    /// last iteration.
    pub(crate) fn slice(
        value: &Value,
        count: usize,
        fill_with: Option<&Value>,
    ) -> Result<Value, Error> {
        if count == 0 {
            return Err(Error::new(ErrorKind::InvalidOperation, "count cannot be 0"));
        }
        // There are `count` slices however few the items: a list of them is
        // bounded as every list made is, and each is an item paid for.
        if count > MAX_ITEMS {
            return Err(too_many());
        }
        ok!(fuel::consume_items(count));
        let items = ok!(gone_through(value));
        let len = items.len();
        let items_per_slice = len / count;
        let slices_with_extra = len % count;
        let mut offset = 0;
        let mut rv = Vec::with_capacity(count);

        for slice in 0..count {
            let start = offset + slice * items_per_slice;
            if slice < slices_with_extra {
                offset += 1;
            }
            let end = offset + (slice + 1) * items_per_slice;
            let tmp = &items[start..end];

            if let Some(filler) = fill_with
                && slice >= slices_with_extra
            {
                let mut tmp = tmp.to_vec();
                tmp.push(filler.clone());
                rv.push(Value::from(tmp));
                continue;
            }

            rv.push(Value::from(tmp.to_vec()));
        }

        Ok(Value::from(rv))
    }

    /// Batch items.
    ///
    /// This filter works pretty much like `slice` just the other way round. It
    /// returns a list of lists with the given number of items. If you provide a
    /// second parameter this is used to fill up missing items.
    ///
    /// ```jinja
    /// <table>
    ///   {% for row in items|batch(3, '&nbsp;') %}
    ///   <tr>
    ///   {% for column in row %}
    ///     <td>{{ column }}</td>
    ///   {% endfor %}
    ///   </tr>
    ///   {% endfor %}
    /// </table>
    /// ```
    pub(crate) fn batch(
        value: &Value,
        count: usize,
        fill_with: Option<Value>,
    ) -> Result<Value, Error> {
        if count == 0 {
            return Err(Error::new(ErrorKind::InvalidOperation, "count cannot be 0"));
        }
        let items = ok!(gone_through(value));
        // The items are the ones there were; what fills out the last batch to
        // `count` is made here -- paid for, and bounded as every list made is.
        let short = items.len() % count;
        let fillers = if fill_with.is_some() && short != 0 {
            count - short
        } else {
            0
        };
        if fillers != 0 && count > MAX_ITEMS {
            return Err(too_many());
        }
        ok!(fuel::consume_items(fillers));
        let mut rv = Vec::with_capacity(items.len().div_ceil(count));
        let mut items = items.into_iter();
        while items.len() != 0 {
            let mut batch: Vec<Value> = items.by_ref().take(count).collect();
            if let Some(ref filler) = fill_with {
                batch.resize(count, filler.clone());
            }
            rv.push(Value::from(batch));
        }
        Ok(Value::from(rv))
    }

    /// Indents every line but the first by `width` spaces -- four unless
    /// given, or the text `width` is -- the first too with `first`, and empty
    /// lines too with `blank`: Jinja2's `indent(width, first, blank)`.
    ///
    /// ```jinja
    /// config:
    /// {{ global_config|indent(2) }}
    /// ```
    pub(crate) fn indent(
        value: &Value,
        width: Option<Value>,
        first: Option<bool>,
        blank: Option<bool>,
    ) -> Result<Value, Error> {
        ok!(refuse_undefined(value));
        // Text only: Jinja2 adds a line break to it, which nothing else takes.
        let Some(text) = value.as_str() else {
            return Err(Error::new(
                ErrorKind::InvalidOperation,
                format!("indent takes text, not {}", value.kind()),
            ));
        };
        let (first, blank) = (first.unwrap_or(false), blank.unwrap_or(false));
        let lines = splitlines(text);
        // The indention is every line's but the first's, and the first's too
        // with `first`: what that adds is known, bounded and paid for before
        // any of it is made -- a width nothing is indented by costs nothing.
        let places = lines.len() - 1 + usize::from(first);
        let width = match width {
            None => Indention::Spaces(4),
            Some(ref width) if let Some(text) = width.as_str() => Indention::Text(text.to_owned()),
            // As Python repeats a space: none for a width below one.
            Some(width) => {
                Indention::Spaces(usize::try_from(ok!(i128::try_from(width))).unwrap_or(0))
            }
        };
        let added = width.len().saturating_mul(places);
        if text.len().saturating_add(added) > MAX_TEXT {
            return Err(too_long());
        }
        ok!(fuel::consume_items(added));
        let indention = match width {
            _ if places == 0 => String::new(),
            Indention::Spaces(width) => " ".repeat(width),
            Indention::Text(text) => text,
        };

        // Jinja2's algorithm, line for line: the lines Python's `splitlines`
        // finds in the text with a line break added, joined with a line
        // break and the indention -- the first line not indented unless
        // `first`, and an empty one not unless `blank`.
        let mut rv = String::with_capacity(text.len());
        if blank {
            for (index, line) in lines.iter().enumerate() {
                if index > 0 {
                    rv.push('\n');
                    rv.push_str(&indention);
                }
                rv.push_str(line);
            }
        } else {
            for (index, line) in lines.iter().enumerate() {
                if index > 0 {
                    rv.push('\n');
                    if !line.is_empty() {
                        rv.push_str(&indention);
                    }
                }
                rv.push_str(line);
            }
        }
        if first {
            rv.insert_str(0, &indention);
        }
        Ok(if value.is_safe() {
            Value::from_safe_string(rv)
        } else {
            Value::from(rv)
        })
    }

    /// What `indent` indents by: spaces, or the text given.
    enum Indention {
        Spaces(usize),
        Text(String),
    }

    impl Indention {
        fn len(&self) -> usize {
            match self {
                Indention::Spaces(width) => *width,
                Indention::Text(text) => text.len(),
            }
        }
    }

    /// The lines Python's `str.splitlines` finds in `text` with a `\n` added,
    /// which is how Jinja2's `indent` reads it: split at every line boundary
    /// Python knows, and a last empty line kept where the text ended with one.
    fn splitlines(text: &str) -> Vec<&str> {
        let mut lines = Vec::new();
        let mut start = 0;
        let mut chars = text.char_indices().peekable();
        while let Some((at, c)) = chars.next() {
            let end = match c {
                '\r' if chars.peek().is_some_and(|&(_, next)| next == '\n') => {
                    chars.next();
                    at + 2
                }
                '\n' | '\r' | '\u{b}' | '\u{c}' | '\u{1c}' | '\u{1d}' | '\u{1e}' | '\u{85}'
                | '\u{2028}' | '\u{2029}' => at + c.len_utf8(),
                _ => continue,
            };
            lines.push(&text[start..at]);
            start = end;
        }
        // The line break Jinja2 adds ends the last line, empty or not.
        lines.push(&text[start..]);
        lines
    }

    /// `select` and `reject`, `selectattr` and `rejectattr`: the items, or
    /// an attribute of each, that pass a test -- or with `invert`, that fail
    /// it.
    fn select_or_reject(
        state: &State,
        invert: bool,
        value: &Value,
        attr: Option<Cow<'_, str>>,
        test_name: Option<Cow<'_, str>>,
        args: crate::value::Rest<Value>,
    ) -> Result<Vec<Value>, Error> {
        let mut rv = vec![];
        // Nothing to go through where there is nothing, as Jinja2 has it:
        // none, nought, false and empty give no items rather than an error.
        if !ok!(crate::utils::is_true(value)) {
            return Ok(rv);
        }
        let test = if let Some(test_name) = test_name {
            Some(ok!(state
                .env()
                .get_test(&test_name)
                .ok_or_else(|| Error::from(ErrorKind::UnknownTest))))
        } else {
            None
        };
        for value in ok!(gone_through(value)) {
            let test_value = if let Some(ref attr) = attr {
                ok!(value.get_path(attr))
            } else {
                value.clone()
            };
            let passed = if let Some(test) = test {
                let new_args = Some(test_value)
                    .into_iter()
                    .chain(args.0.iter().cloned())
                    .collect::<Vec<_>>();
                ok!(test.call(state, &new_args)).is_true()
            } else {
                ok!(crate::utils::is_true(&test_value))
            };
            if passed != invert {
                rv.push(value);
            }
        }
        Ok(rv)
    }

    /// Creates a new sequence of values that pass a test.
    ///
    /// Filters a sequence of objects by applying a test to each object.
    /// Only values that pass the test are included.
    ///
    /// If no test is specified, each object will be evaluated as a boolean.
    ///
    /// ```jinja
    /// {{ [1, 2, 3, 4]|select("odd") }} -> [1, 3]
    /// {{ [false, null, 42]|select }} -> [42]
    /// ```
    pub(crate) fn select(
        state: &State,
        value: Value,
        test_name: Option<Cow<'_, str>>,
        args: crate::value::Rest<Value>,
    ) -> Result<Vec<Value>, Error> {
        select_or_reject(state, false, &value, None, test_name, args)
    }

    /// Creates a new sequence of values of which an attribute passes a test.
    ///
    /// This functions like [`select`] but it will test an attribute of the
    /// object itself:
    ///
    /// ```jinja
    /// {{ users|selectattr("is_active") }} -> all users where x.is_active is true
    /// {{ users|selectattr("id", "even") }} -> returns all users with an even id
    /// ```
    pub(crate) fn selectattr(
        state: &State,
        value: Value,
        attr: Cow<'_, str>,
        test_name: Option<Cow<'_, str>>,
        args: crate::value::Rest<Value>,
    ) -> Result<Vec<Value>, Error> {
        select_or_reject(state, false, &value, Some(attr), test_name, args)
    }

    /// Creates a new sequence of values that don't pass a test.
    ///
    /// This is the inverse of [`select`].
    pub(crate) fn reject(
        state: &State,
        value: Value,
        test_name: Option<Cow<'_, str>>,
        args: crate::value::Rest<Value>,
    ) -> Result<Vec<Value>, Error> {
        select_or_reject(state, true, &value, None, test_name, args)
    }

    /// Creates a new sequence of values of which an attribute does not pass a test.
    ///
    /// This functions like [`select`] but it will test an attribute of the
    /// object itself:
    ///
    /// ```jinja
    /// {{ users|rejectattr("is_active") }} -> all users where x.is_active is false
    /// {{ users|rejectattr("id", "even") }} -> returns all users with an odd id
    /// ```
    pub(crate) fn rejectattr(
        state: &State,
        value: Value,
        attr: Cow<'_, str>,
        test_name: Option<Cow<'_, str>>,
        args: crate::value::Rest<Value>,
    ) -> Result<Vec<Value>, Error> {
        select_or_reject(state, true, &value, Some(attr), test_name, args)
    }

    /// Applies a filter to a sequence of objects or looks up an attribute.
    ///
    /// This is useful when dealing with lists of objects but you are really
    /// only interested in a certain value of it.
    ///
    /// The basic usage is mapping on an attribute. Given a list of users
    /// you can for instance quickly select the username and join on it:
    ///
    /// ```jinja
    /// {{ users|map(attribute='username')|join(', ') }}
    /// ```
    ///
    /// You can specify a `default` value to use if an object in the list does
    /// not have the given attribute.
    ///
    /// ```jinja
    /// {{ users|map(attribute="username", default="Anonymous")|join(", ") }}
    /// ```
    ///
    /// Alternatively you can have `map` invoke a filter by passing the name of the
    /// filter and the arguments afterwards. A good example would be applying a
    /// text conversion filter on a sequence:
    ///
    /// ```jinja
    /// Users on this page: {{ titles|map('lower')|join(', ') }}
    /// ```
    pub(crate) fn map(
        state: &State,
        value: &Value,
        args: crate::value::Rest<Value>,
    ) -> Result<Vec<Value>, Error> {
        let mut rv = Vec::with_capacity(value.len().unwrap_or(0));
        // As `select`: none, nought, false and empty are no items.
        if !ok!(crate::utils::is_true(value)) {
            return Ok(rv);
        }

        // attribute mapping
        let (args, kwargs): (&[Value], Kwargs) = crate::value::from_args(&args)?;

        if let Some(attr) = ok!(kwargs.get::<Option<Value>>("attribute")) {
            if !args.is_empty() {
                return Err(Error::from(ErrorKind::TooManyArguments));
            }
            let default = if kwargs.has("default") {
                ok!(kwargs.get::<Value>("default"))
            } else {
                Value::UNDEFINED
            };
            for value in ok!(gone_through(value)) {
                let sub_val = match attr.as_str() {
                    Some(path) => value.get_path(path),
                    None => value.get_item(&attr),
                };
                rv.push(match (sub_val, &default) {
                    (Ok(attr), _) => {
                        if attr.is_undefined() {
                            default.clone()
                        } else {
                            attr
                        }
                    }
                    (Err(_), default) if !default.is_undefined() => default.clone(),
                    (Err(err), _) => return Err(err),
                });
            }
            ok!(kwargs.assert_all_used());
            return Ok(rv);
        }

        // filter mapping
        let filter_name = ok!(args
            .first()
            .ok_or_else(|| Error::new(ErrorKind::InvalidOperation, "filter name is required")));
        let filter_name = ok!(filter_name.as_str().ok_or_else(|| {
            Error::new(ErrorKind::InvalidOperation, "filter name must be a string")
        }));

        let filter = ok!(state
            .env()
            .get_filter(filter_name)
            .ok_or_else(|| Error::from(ErrorKind::UnknownFilter)));
        for value in ok!(gone_through(value)) {
            let new_args = Some(value.clone())
                .into_iter()
                .chain(args.iter().skip(1).cloned())
                .collect::<Vec<_>>();
            rv.push(ok!(filter.call(state, &new_args)));
        }
        Ok(rv)
    }

    #[derive(Debug)]
    /// A group `groupby` makes: its key, and the items that have it, as a
    /// pair and by name.
    struct GroupTuple {
        grouper: Value,
        list: Vec<Value>,
    }

    impl Object for GroupTuple {
        fn repr(self: &Arc<Self>) -> ObjectRepr {
            ObjectRepr::Seq
        }

        fn get_value(self: &Arc<Self>, key: &Value) -> Option<Value> {
            match (key.as_usize(), key.as_str()) {
                (Some(0), None) | (None, Some("grouper")) => Some(self.grouper.clone()),
                (Some(1), None) | (None, Some("list")) => {
                    let this = Arc::clone(self);
                    Some(Value::make_iterable(move || {
                        let this = Arc::clone(&this);
                        (0..this.list.len()).map(move |index| this.list[index].clone())
                    }))
                }
                _ => None,
            }
        }

        fn enumerate(self: &Arc<Self>) -> Enumerator {
            Enumerator::Seq(2)
        }
    }

    /// Groups the items by an attribute of each -- dotted for a path --
    /// sorted by it, case-insensitively unless `case_sensitive`, an item
    /// without it taking `default`. Each group is `(grouper, list)`, and its
    /// grouper is the first item's own value of the attribute: Jinja2's
    /// `groupby(attribute, default, case_sensitive)`.
    ///
    /// ```jinja
    /// {% for city, items in users|groupby('city') %}
    ///   {{ city }}: {{ items|map(attribute='name')|join(', ') }}
    /// {% endfor %}
    /// ```
    pub(crate) fn groupby(
        value: &Value,
        attribute: Cow<'_, str>,
        default: Given,
        case_sensitive: Option<bool>,
    ) -> Result<Value, Error> {
        let default = default.0.unwrap_or(Value::UNDEFINED);
        let case_sensitive = case_sensitive.unwrap_or(false);
        // Each item by what it sorts by, and the value its group is shown by.
        let mut keyed: Vec<(Value, Value, Value)> = ok!(gone_through(value))
            .into_iter()
            .map(|item| {
                let grouper = item.get_path_or_default(&attribute, &default);
                (lowered(grouper.clone(), case_sensitive), grouper, item)
            })
            .collect();
        ok!(assert_sortable(keyed.iter().map(|(key, ..)| key)));
        keyed.sort_by(|(a, ..), (b, ..)| a.cmp(b));

        let mut rv = Vec::new();
        let mut current: Option<(Value, Value, Vec<Value>)> = None;
        for (key, grouper, item) in keyed {
            match current {
                Some((ref first, _, ref mut list)) if *first == key => list.push(item),
                _ => {
                    if let Some((_, grouper, list)) = current.take() {
                        rv.push(Value::from_object(GroupTuple { grouper, list }));
                    }
                    current = Some((key, grouper, vec![item]));
                }
            }
        }
        if let Some((_, grouper, list)) = current {
            rv.push(Value::from_object(GroupTuple { grouper, list }));
        }
        Ok(Value::from_object(rv))
    }

    /// Returns the items without repeats, each where it first appears --
    /// case-insensitively unless `case_sensitive`, by an attribute of each
    /// with `attribute`.
    ///
    /// ```jinja
    /// {{ ['foo', 'bar', 'foobar', 'FooBar']|unique|list }}
    ///   -> ['foo', 'bar', 'foobar']
    /// ```
    pub(crate) fn unique(
        values: &Value,
        case_sensitive: Option<bool>,
        attribute: Option<Cow<'_, str>>,
    ) -> Result<Value, Error> {
        use std::collections::BTreeSet;

        let case_sensitive = case_sensitive.unwrap_or(false);
        let mut rv = Vec::new();
        let mut seen = BTreeSet::new();
        let iter = ok!(gone_through(values));
        for item in iter {
            let key = match attribute.as_deref() {
                Some(attribute) => item.get_path_or_default(attribute, &Value::UNDEFINED),
                None => item.clone(),
            };
            ok!(crate::value::assert_hashable(&key));
            if seen.insert(lowered(key, case_sensitive)) {
                rv.push(item);
            }
        }
        Ok(Value::from(rv))
    }

    /// Chain two or more iterable objects as a single iterable object.
    ///
    /// If all the individual objects are dictionaries, then the final chained object
    /// also acts like a dictionary -- you can lookup a key, or iterate over the keys
    /// etc. Note that the dictionaries are not merged, so if there are duplicate keys,
    /// then the lookup will return the value from the last matching dictionary in the
    /// chain.
    ///
    /// If all the individual objects are sequences, then the final chained
    /// object also acts like a list as if the lists are appended.
    ///
    /// Otherwise, the chained object acts like an iterator chaining individual
    /// iterators, but it cannot be indexed.
    ///
    /// ```jinja
    /// {{ users | chain(moreusers) | length }}
    /// {% for user, info in shard0 | chain(shard1, shard2) | dictsort %}
    ///   {{user}}: {{info}}
    /// {% endfor %}
    /// {{ list1 | chain(list2) | attr(1) }}
    /// ```
    pub(crate) fn chain(value: &Value, others: crate::value::Rest<Value>) -> Value {
        let all_values = Some(value.clone())
            .into_iter()
            .chain(others.0.iter().cloned())
            .collect::<Vec<_>>();

        if all_values.iter().all(|v| v.kind() == ValueKind::Map) {
            Value::from_object(MergeDict::new(all_values))
        } else if all_values
            .iter()
            .all(|v| matches!(v.kind(), ValueKind::Seq))
        {
            Value::from_object(MergeSeq::new(all_values))
        } else {
            // General iterator chaining behavior
            let values: Arc<[Value]> = all_values.into();
            Value::make_iterable(move || {
                let values = Arc::clone(&values);
                // A fuel for each value started on, empty or not.
                (0..values.len())
                    .take_while(|_| fuel::step())
                    .flat_map(move |index| match values[index].try_iter() {
                        Ok(iter) => Box::new(iter) as Box<dyn Iterator<Item = Value> + Send + Sync>,
                        Err(err) => Box::new(Some(Value::from(err)).into_iter())
                            as Box<dyn Iterator<Item = Value> + Send + Sync>,
                    })
            })
        }
    }

    /// Zip multiple iterables into tuples.
    ///
    /// This filter works like the Python `zip` function. It takes one or more
    /// iterables and returns an iterable of tuples where each tuple contains
    /// one element from each input iterable. The iteration stops when the
    /// shortest iterable is exhausted.
    ///
    /// ```jinja
    /// {{ [1, 2, 3]|zip(['a', 'b', 'c']) }}
    /// -> [(1, 'a'), (2, 'b'), (3, 'c')]
    ///
    /// {{ [1, 2]|zip(['a', 'b', 'c'], ['x', 'y', 'z']) }}
    /// -> [(1, 'a', 'x'), (2, 'b', 'y')]
    /// ```
    pub(crate) fn zip(value: Value, others: Rest<Value>) -> Result<Value, Error> {
        let all_values = Some(value).into_iter().chain(others.0).collect::<Vec<_>>();

        // Validate all values are iterable and calculate minimum length
        let mut known_len: Option<usize> = None;
        for val in &all_values {
            match val.try_iter() {
                Ok(_) => {
                    // If all values have known lengths, track the minimum
                    if let Some(len) = val.len() {
                        known_len = Some(match known_len {
                            None => len,
                            Some(current_min) => current_min.min(len),
                        });
                    } else {
                        // If any value doesn't have a known length, we can't know the zip length
                        known_len = None;
                        break;
                    }
                }
                Err(_) => {
                    return Err(Error::new(
                        ErrorKind::InvalidOperation,
                        format!("zip filter argument must be iterable, got {}", val.kind()),
                    ));
                }
            }
        }

        Ok(Value::make_iterable(
            move || -> Box<dyn Iterator<Item = Value> + Send + Sync> {
                let values = &all_values;
                // Each time it is gone through -- or asked whether it is
                // empty -- every one of its values is started on: a fuel each.
                if !fuel::steps(values.len()) {
                    return Box::new(std::iter::empty());
                }
                let iter = std::iter::from_fn({
                    let mut iters = values
                        .iter()
                        .map(|val| val.try_iter().ok())
                        .collect::<Option<Vec<_>>>()
                        .unwrap_or_default();

                    move || {
                        if iters.is_empty() {
                            return None;
                        }

                        let mut tuple = Vec::with_capacity(iters.len());
                        for iter in &mut iters {
                            match iter.next() {
                                Some(val) => tuple.push(val),
                                None => return None,
                            }
                        }
                        Some(Value::from(tuple))
                    }
                });

                if let Some(len) = known_len {
                    Box::new(LenIterWrap(len, iter))
                        as Box<dyn Iterator<Item = Value> + Send + Sync>
                } else {
                    Box::new(iter) as Box<dyn Iterator<Item = Value> + Send + Sync>
                }
            },
        ))
    }

    /// Apply the given values to a [printf-style] format string, as Python's
    /// `format % values` does -- positional arguments or keyword ones, not both.
    ///
    /// ```jinja
    /// {{ "%s, %s!"|format(greeting, name) }}
    /// -> Hello, World!
    /// {{ "%(port)5d"|format(port=80) }}
    /// ->    80
    /// ```
    ///
    /// [printf-style]: https://docs.python.org/3/library/stdtypes.html#printf-style-string-formatting
    pub(crate) fn format(
        format_str: &Value,
        args: Rest<Value>,
        kwargs: Kwargs,
    ) -> Result<Value, Error> {
        ok!(crate::utils::assert_defined(format_str));
        // Any value's text, as Jinja2 takes it.
        let text = format_str.to_string();
        let string = format_str.as_str().unwrap_or(&text);
        let mapping = Value::from(kwargs);
        let no_kwargs = mapping.len().is_none_or(|len| len == 0);
        let args = match (args.0.is_empty(), no_kwargs) {
            (_, true) => printf::Args::Positional(&args),
            (true, false) => printf::Args::Mapping(&mapping),
            (false, false) => {
                return Err(Error::new(
                    ErrorKind::InvalidOperation,
                    "can't handle positional and keyword arguments at the same time",
                ));
            }
        };
        if !format_str.is_safe() {
            return printf::format(string, args, &|_, _| Ok(None)).map(Value::from);
        }
        let output = ok!(printf::format(string, args, &|value, conversion| {
            if conversion == Conversion::Character {
                return Err(Error::new(
                    ErrorKind::InvalidOperation,
                    "character formatting is not supported for safe format strings",
                ));
            }
            // Strings are escaped before applying width and precision,
            // matching MarkupSafe.  Numbers stay typed so numeric
            // conversion specifiers continue to work.
            if value.is_safe() || matches!(value.kind(), ValueKind::Bool | ValueKind::Number) {
                Ok(None)
            } else {
                escape_html(value).map(|escaped| Some(Value::from(escaped.to_string())))
            }
        }));
        Ok(Value::from_safe_string(output))
    }
}

pub(crate) use self::builtins::*;
