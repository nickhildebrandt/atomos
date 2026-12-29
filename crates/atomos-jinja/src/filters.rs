// SPDX-License-Identifier: Apache-2.0
//
// From MiniJinja 2.24.0's `filters` by Armin Ronacher, under the Apache License
// 2.0 (ATTRIBUTION.md); changed for atomos: Jinja2's filters with Python's
// answers, those Q-127 added among them.

//! The built-in filters: Jinja2's, written `value|name(arguments)`.
//!
//! Each is a function the environment holds under its name
//! ([`defaults`](crate::defaults) says which name is which); the engine
//! turns a template's arguments into the function's parameters, and a value
//! of the wrong kind into an error before the function is called.
//!
//! Where a filter makes text from text, it keeps the input's safety: a safe
//! string stays safe, so that escaping it again does not double it.

use crate::error::Error;
use crate::escaping::{AutoEscape, write_escaped};
use crate::macros::ok;
use crate::output::Output;
use crate::value::Value;
use crate::vm::State;

pub(crate) use builtins::*;

/// Marks a value as safe.  This converts it into a string.
///
/// When a value is marked as safe, no further auto escaping will take place.
pub(crate) fn safe(v: String) -> Value {
    Value::from_safe_string(v)
}

/// Escapes a value for HTML, as Jinja2's `|escape` and `|e` do whatever the
/// template's own escaping: a safe value as it is, anything else as text.
pub(crate) fn escape(v: &Value) -> Result<Value, Error> {
    ok!(crate::undefined::assert_defined(v));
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

#[expect(
    clippy::needless_pass_by_value,
    reason = "arguments arrive as values: `Kwargs`, `Rest` and `StringInput` have no borrowed form"
)]
mod builtins {
    use std::borrow::Cow;
    use std::cmp::Ordering;
    use std::fmt::Write as _;
    use std::sync::Arc;

    use super::{AutoEscape, Error, State, Value, escape_html};
    use crate::bounds::{
        MAX_ITEMS, MAX_TEXT, collect_bounded, push_bounded, text_of, too_long, too_many,
    };
    use crate::error::ErrorKind;
    use crate::macros::{ok, some};
    use crate::numeric;
    use crate::printf::{self, Conversion};
    use crate::splitting::splitn_whitespace;
    use crate::value::merge_object::{MergeDict, MergeSeq};
    use crate::value::ops::{self, LenIterWrap, as_f64};
    use crate::value::{
        Enumerator, Given, Kwargs, Object, ObjectRepr, Rest, StringInput, ValueKind, ValueRepr,
        assert_sortable, assert_sortable_as_lists,
    };
    use crate::vm::fuel::{self, Walk};

    /// Converts a value to uppercase.
    ///
    /// ```jinja
    /// <h1>{{ chapter.title|upper }}</h1>
    /// ```
    ///
    /// The text is mapped whole before the render holds the result to the
    /// bound on text: a character can become three (U+0390 becomes U+0399
    /// U+0308 U+0301), so 16 MiB of text takes up to 48 MiB for the moment
    /// before the result is refused. As `lower`, `title` and `capitalize`, which map as Python
    /// does, a word at a time where a capital sigma ends one.
    pub(crate) fn upper(value: StringInput<'_>) -> Result<Value, Error> {
        ok!(fuel::walk(Walk::Transformed, value.as_str().len()));
        let output = value.as_str().to_uppercase();
        Ok(value.preserve_safety(output))
    }

    /// Converts a value to lowercase.
    ///
    /// ```jinja
    /// <h1>{{ chapter.title|lower }}</h1>
    /// ```
    ///
    /// Mapped whole before the bound is held, as [`upper`] is.
    pub(crate) fn lower(value: StringInput<'_>) -> Result<Value, Error> {
        ok!(fuel::walk(Walk::Transformed, value.as_str().len()));
        let output = value.as_str().to_lowercase();
        Ok(value.preserve_safety(output))
    }

    /// Converts a value to title case, as Jinja2 does: a word begins after
    /// whitespace, `-`, `(`, `{`, `[` or `<`, and its first character is
    /// upper case and the rest lower -- lowered as one text, as Python's
    /// `str.lower` lowers it, so that a capital sigma ending a word becomes
    /// the final sigma. An apostrophe begins nothing: `they're` is `They're`.
    ///
    /// ```jinja
    /// <title>{{ title|title }}</title>
    /// ```
    pub(crate) fn title(v: Cow<'_, str>) -> Result<String, Error> {
        ok!(fuel::walk(Walk::Transformed, v.len()));
        let between =
            |c: char| crate::unicode::is_space(c) || matches!(c, '-' | '(' | '{' | '[' | '<');
        let mut rv = String::with_capacity(v.len());
        if v.is_ascii() {
            // A byte at a time: ASCII cases one character to one, with no
            // sigma to look after.
            let mut word = false;
            rv.extend(v.bytes().map(|byte| {
                let c = char::from(byte);
                let titled = if between(c) {
                    c
                } else if word {
                    c.to_ascii_lowercase()
                } else {
                    c.to_ascii_uppercase()
                };
                word = !between(c);
                titled
            }));
            return Ok(rv);
        }
        let mut rest = v.as_ref();
        // A run of characters between words, or a word, at a time.
        while let Some(first) = rest.chars().next() {
            let end = rest
                .find(|c| between(c) != between(first))
                .unwrap_or(rest.len());
            let (run, after) = rest.split_at(end);
            if between(first) {
                rv.push_str(run);
            } else {
                rv.extend(first.to_uppercase());
                rv.push_str(&run[first.len_utf8()..].to_lowercase());
            }
            rest = after;
        }
        Ok(rv)
    }

    /// The text in lower case but for its first character, in title case:
    /// Python's `str.capitalize`.
    ///
    /// ```jinja
    /// <h1>{{ chapter.title|capitalize }}</h1>
    /// ```
    pub(crate) fn capitalize(value: StringInput<'_>) -> Result<Value, Error> {
        let text = value.as_str();
        ok!(fuel::walk(Walk::Transformed, text.len()));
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
        Ok(value.preserve_safety(output))
    }

    /// The characters `trim` takes away, looked up as fast as their number
    /// allows: a few one after another, more in a table -- ASCII's, and
    /// those past ASCII in order. Nothing is made for them beyond what they
    /// are, which their walk pays for.
    enum Trimmed {
        Few(Vec<char>),
        Many {
            ascii: [bool; 128],
            beyond: Vec<char>,
        },
    }

    impl Trimmed {
        /// How many characters are looked through one after another.
        const FEW: usize = 8;

        fn of(chars: &str) -> Trimmed {
            if chars.chars().nth(Self::FEW).is_none() {
                return Trimmed::Few(chars.chars().collect());
            }
            let mut ascii = [false; 128];
            let mut beyond = Vec::new();
            for c in chars.chars() {
                match ascii.get_mut(usize::from(u8::try_from(c).unwrap_or(u8::MAX))) {
                    Some(slot) => *slot = true,
                    None => beyond.push(c),
                }
            }
            beyond.sort_unstable();
            beyond.dedup();
            Trimmed::Many { ascii, beyond }
        }

        fn holds(&self, c: char) -> bool {
            match self {
                Trimmed::Few(chars) => chars.contains(&c),
                Trimmed::Many { ascii, beyond } => {
                    match ascii.get(usize::from(u8::try_from(c).unwrap_or(u8::MAX))) {
                        Some(&held) => held,
                        None => beyond.binary_search(&c).is_ok(),
                    }
                }
            }
        }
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
        ok!(fuel::walk(Walk::Read, value.as_str().len()));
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
        ok!(crate::undefined::assert_defined(v));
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
    /// Python's key is, and paid for: not again at every comparison. Text
    /// that lowering leaves as it is -- most keys -- is its own key, and
    /// nothing is copied for it.
    fn lowered(key: Value, case_sensitive: bool) -> Value {
        match key.as_str() {
            Some(text) if !case_sensitive => {
                fuel::walked(Walk::Read, text.len());
                if lowered_already(text) {
                    key
                } else {
                    Value::from(text.to_lowercase())
                }
            }
            _ => key,
        }
    }

    /// Whether lowering leaves `text` as it is: no character in it that
    /// lowering changes -- a capital sigma, which lowers as its place says,
    /// among them.
    fn lowered_already(text: &str) -> bool {
        text.chars().all(|c| {
            if c.is_ascii() {
                !c.is_ascii_uppercase()
            } else {
                let mut lowered = c.to_lowercase();
                lowered.next() == Some(c) && lowered.next().is_none()
            }
        })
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
        ok!(crate::undefined::assert_defined(v));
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
            ok!(fuel::walk(Walk::Read, string.len()));
            Ok(value.preserve_safety(string.chars().rev().collect()))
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
    pub(crate) fn trim(
        value: StringInput<'_>,
        chars: Option<Cow<'_, str>>,
    ) -> Result<Value, Error> {
        ok!(fuel::walk(Walk::Read, value.as_str().len()));
        let output = match chars {
            Some(chars) => {
                // The characters set apart once, and each of the text's
                // looked up in them at once, however many they are.
                ok!(fuel::walk(Walk::Transformed, chars.len()));
                let trimmed = Trimmed::of(&chars);
                value
                    .as_str()
                    .trim_matches(|c| trimmed.holds(c))
                    .to_string()
            }
            None => value
                .as_str()
                .trim_matches(crate::unicode::is_space)
                .to_string(),
        };
        Ok(value.preserve_safety(output))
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
            for (index, item) in iter.enumerate() {
                if index > 0 {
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
            for (index, item) in iter.enumerate() {
                if index > 0 {
                    ok!(push_bounded(&mut output, joiner));
                }
                match item.as_str() {
                    Some(safe) if item.is_safe() => ok!(push_bounded(&mut output, safe)),
                    _ => ok!(push_bounded(&mut output, &ok!(state.format(&item)))),
                }
            }
            Ok(output)
        }

        let joiner_str = joiner.as_ref().map_or_default(StringInput::as_str);
        ok!(crate::undefined::assert_defined(value));
        let iter = ok!(crate::undefined::try_iter(value)
            .map_err(|error| {
                Error::new(
                    ErrorKind::InvalidOperation,
                    format!("cannot join value of type {}", value.kind()),
                )
                .with_source(error)
            })
            .and_then(crate::bounds::collect_bounded));
        // Each item -- or its attribute -- is written as text, and an
        // undefined one is refused, as `StrictUndefined` refuses to be text
        // in Jinja2's join.
        let items: Vec<Value> = ok!(iter
            .into_iter()
            .map(|item| {
                let value = match attribute.as_deref() {
                    Some(attribute) => item.get_path_or_default(attribute, &Value::UNDEFINED),
                    None => item,
                };
                crate::undefined::assert_defined(&value).map(|()| value)
            })
            .collect());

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
        ok!(fuel::walk(Walk::Read, string.len()));
        // Python splits at most `maxsplit` times, into one piece more; a negative
        // `maxsplit` is no limit.
        let maxsplits = maxsplits
            .and_then(|x| usize::try_from(x).ok())
            .map(|x| x.saturating_add(1));
        let wrap = |item: &str| value.preserve_safety(item.to_owned());

        // Materialize into a sequence (like `lines`) so negative indexing and
        // slicing work, e.g. `("1.2.3"|split("."))[-1]`.
        let pieces = match (split, maxsplits) {
            (None, None) => collect_bounded(
                string
                    .split(crate::unicode::is_space)
                    .filter(|piece| !piece.is_empty())
                    .map(wrap),
            ),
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
        ok!(fuel::walk(Walk::Read, string.len()));
        collect_bounded(
            string
                .lines()
                .map(|line| value.preserve_safety(line.to_owned())),
        )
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
            Some(boolean) => ok!(crate::undefined::is_true(&boolean)),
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
        crate::undefined::try_iter(value).and_then(crate::bounds::collect_bounded)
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
        ok!(fuel::walk(
            Walk::Read,
            value.text_bytes().map_or(0, <[u8]>::len)
        ));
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
        ok!(fuel::walk(
            Walk::Read,
            value.text_bytes().map_or(0, <[u8]>::len)
        ));
        let fallback = || default.0.clone().unwrap_or_else(|| Value::from(0.0));
        match &value.0 {
            ValueRepr::String(s, _) => Ok(str_to_float(s).map_or_else(fallback, Value::from)),
            ValueRepr::SmallStr(s) => {
                Ok(str_to_float(s.as_str()).map_or_else(fallback, Value::from))
            }
            ValueRepr::Invalid(_) => value.clone().validate(),
            _ => Ok(as_f64(value).map_or_else(fallback, Value::from)),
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
            // Each addition as `+` makes it in a template, an instruction.
            ok!(fuel::consume(1));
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
        // An integer rounds to an integer, as Python's `round` keeps an `int`
        // -- a truth among them, which Python counts as 0 or 1.
        let int = if value.kind() == ValueKind::Bool {
            Some(i128::from(value.is_true()))
        } else {
            i128::try_from(value.clone())
                .ok()
                .filter(|_| value.is_integer())
        };
        if method == "common"
            && let Some(int) = int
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
            as_f64(value).filter(|_| value.is_number() || value.kind() == ValueKind::Bool)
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
            Ok(string
                .chars()
                .next_back()
                .map_or(Value::UNDEFINED, |ch| value.preserve_safety(ch.to_string())))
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
        let iter = ok!(crate::undefined::try_iter(value)
            .map_err(|error| {
                Error::new(ErrorKind::InvalidOperation, "cannot convert value to list")
                    .with_source(error)
            })
            .and_then(crate::bounds::collect_bounded));
        let case_sensitive = case_sensitive.unwrap_or(false);
        let keyed: Vec<(Value, Value)> = iter
            .into_iter()
            .map(|item| (sort_key(&item, attribute, case_sensitive), item))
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
    /// comma-separated for several -- of it; each lowered unless
    /// `case_sensitive`, every one of several as Jinja2's
    /// `make_multi_attrgetter` lowers each.
    fn sort_key(item: &Value, attribute: Option<&str>, case_sensitive: bool) -> Value {
        let Some(attribute) = attribute else {
            return lowered(item.clone(), case_sensitive);
        };
        let keys: Vec<&str> = attribute
            .split(',')
            .map(str::trim)
            .filter(|key| !key.is_empty())
            .collect();
        if keys.len() > 1 {
            Value::from_iter(keys.iter().map(|key| {
                lowered(
                    item.get_path_or_default(key, &Value::UNDEFINED),
                    case_sensitive,
                )
            }))
        } else {
            lowered(
                item.get_path_or_default(
                    keys.first().copied().unwrap_or(attribute),
                    &Value::UNDEFINED,
                ),
                case_sensitive,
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
        let iter = ok!(crate::undefined::try_iter(value)
            .map_err(|error| {
                Error::new(ErrorKind::InvalidOperation, "cannot convert value to list")
                    .with_source(error)
            })
            .and_then(crate::bounds::collect_bounded));
        let case_sensitive = case_sensitive.unwrap_or(false);
        let mut keyed: Vec<(Value, Value)> = iter
            .into_iter()
            .map(|item| (sort_key(&item, attribute.as_deref(), case_sensitive), item))
            .collect();
        // An undefined key -- an item without the attribute among them -- is
        // refused always, also in a list of one, which Jinja2 never compares
        // and so lets through (`refused-strictly`).
        for (key, _) in &keyed {
            ok!(crate::undefined::assert_defined(key));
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
        let iter = ok!(crate::undefined::try_iter(value)
            .map_err(|error| {
                Error::new(ErrorKind::InvalidOperation, "cannot convert value to list")
                    .with_source(error)
            })
            .and_then(crate::bounds::collect_bounded));
        Ok(Value::from(iter))
    }

    /// Converts a value into a string if it's not one already.
    ///
    /// If the string has been marked as safe, that value is preserved.
    pub(crate) fn string(value: &Value) -> Result<Value, Error> {
        ok!(crate::undefined::assert_defined(value));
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
        crate::undefined::is_true(value)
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
        // Every character looked at for a line break Python knows, once to
        // count the lines and once to lay them: two walks.
        ok!(fuel::walk(Walk::Read, text.len()));
        ok!(fuel::walk(Walk::Read, text.len()));
        let width = match width {
            None => Indention::Spaces(4),
            Some(ref width) if let Some(text) = width.as_str() => Indention::Text(text.to_owned()),
            // As Python repeats a space: none for a width below one.
            Some(width) => {
                Indention::Spaces(usize::try_from(ok!(i128::try_from(width))).unwrap_or(0))
            }
        };

        // The indention is every line's but the first's, and the first's
        // too with `first`: what that adds is known, bounded and paid for
        // before any of it is made -- a width nothing is indented by costs
        // nothing. The lines are counted first, and found again as they
        // are laid: none of them held.
        let places = splitlines(text).count() - 1 + usize::from(first);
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
        // `first`, and an empty one not unless `blank`; with `first` the
        // indention goes before all of it, as Jinja2 puts it there.
        let mut rv = String::with_capacity(text.len().saturating_add(added));
        if first {
            rv.push_str(&indention);
        }
        for (index, line) in splitlines(text).enumerate() {
            if index > 0 {
                rv.push('\n');
                if blank || !line.is_empty() {
                    rv.push_str(&indention);
                }
            }
            rv.push_str(line);
        }
        Ok(value.preserve_safety(rv))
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
    /// Found as they are asked for, none of them held.
    fn splitlines(text: &str) -> impl Iterator<Item = &str> {
        let mut start = Some(0);
        let mut chars = text.char_indices().peekable();
        std::iter::from_fn(move || {
            let from = some!(start);
            while let Some((at, c)) = chars.next() {
                let end = match c {
                    '\r' if chars.peek().is_some_and(|&(_, next)| next == '\n') => {
                        chars.next();
                        at + 2
                    }
                    // A carriage return the text ends with makes one line
                    // break with the `\n` Jinja2 adds: the last line.
                    '\r' if chars.peek().is_none() => {
                        start = None;
                        return Some(&text[from..at]);
                    }
                    c if crate::splitting::is_line_break(c) => at + c.len_utf8(),
                    _ => continue,
                };
                start = Some(end);
                return Some(&text[from..at]);
            }
            // The line break Jinja2 adds ends the last line, empty or not.
            start = None;
            Some(&text[from..])
        })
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
        if !ok!(crate::undefined::is_true(value)) {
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
        // The arguments a test is called with, the item's value first: one
        // list for every item, rather than one made for each.
        let mut test_args = Vec::with_capacity(args.0.len() + 1);
        for value in ok!(gone_through(value)) {
            let test_value = if let Some(ref attr) = attr {
                ok!(value.get_path(attr))
            } else {
                value.clone()
            };
            let passed = if let Some(test) = test {
                // Each item tested as `is` tests it in a template: the
                // test's instruction paid for here, its call by the call.
                ok!(fuel::consume(1));
                test_args.clear();
                test_args.push(test_value);
                test_args.extend(args.0.iter().cloned());
                ok!(test.call(state, &test_args)).is_true()
            } else {
                ok!(crate::undefined::is_true(&test_value))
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
        if !ok!(crate::undefined::is_true(value)) {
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
                    (Err(error), _) => return Err(error),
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
        let mut keyed: Vec<(Value, Value, Value)> = ok!(ok!(gone_through(value))
            .into_iter()
            .map(|item| {
                // Each part of the attribute's path paid for as it is looked
                // up (`Value::get_path`); running out ends it here.
                let grouper = item.get_path_or_default(&attribute, &default);
                if fuel::ran_out() {
                    return Err(Error::from(ErrorKind::OutOfFuel));
                }
                Ok((lowered(grouper.clone(), case_sensitive), grouper, item))
            })
            .collect::<Result<_, Error>>());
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
                        Err(error) => Box::new(Some(Value::from(error)).into_iter())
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
        let others = others.0;
        // Every value must be iterable -- each one asked, those after one
        // whose length is unknown too.
        for val in std::iter::once(&value).chain(&others) {
            if val.try_iter().is_err() {
                return Err(Error::new(
                    ErrorKind::InvalidOperation,
                    format!("zip filter argument must be iterable, got {}", val.kind()),
                ));
            }
        }
        // The zip is as long as its shortest value: known where every
        // value's length is.
        let known_len = std::iter::once(&value)
            .chain(&others)
            .map(Value::len)
            .collect::<Option<Vec<_>>>()
            .and_then(|lengths| lengths.into_iter().min());

        Ok(Value::make_iterable(
            move || -> Box<dyn Iterator<Item = Value> + Send + Sync> {
                // Each time it is gone through -- or asked whether it is
                // empty -- every one of its values is started on: a fuel each.
                if !fuel::steps(1 + others.len()) {
                    return Box::new(std::iter::empty());
                }
                // Each was iterable when the zip was made; an object of the
                // caller's own may have stopped being so since, and the zip
                // then holds its error, as a chain does.
                let (mut first, mut rest) = match (
                    value.try_iter(),
                    others
                        .iter()
                        .map(Value::try_iter)
                        .collect::<Result<Vec<_>, _>>(),
                ) {
                    (Ok(first), Ok(rest)) => (first, rest),
                    (Err(error), _) | (_, Err(error)) => {
                        return Box::new(std::iter::once(Value::from(error)));
                    }
                };
                // A tuple has the first value's item and one of each other's:
                // the zip ends with the shortest.
                let iter = std::iter::from_fn(move || {
                    let mut tuple = Vec::with_capacity(1 + rest.len());
                    tuple.push(first.next()?);
                    for iter in &mut rest {
                        tuple.push(iter.next()?);
                    }
                    Some(Value::from(tuple))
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
        ok!(crate::undefined::assert_defined(format_str));
        // Any value's text, as Jinja2 takes it: written out only where the
        // value is no text already, and refused past the most text there is.
        let text = ok!(text_of(format_str));
        let string = text.as_ref();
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

    // --- text laid out, counted and quoted, and markup: Q-127 -------------

    /// Text escaped for HTML, as markupsafe's `escape` writes it.
    fn html_escaped(text: &str) -> String {
        crate::escaping::HtmlEscape(text).to_string()
    }

    /// The value's text in the middle of `width` characters -- 80 unless
    /// given -- as Python's `str.center` puts it: the odd space of the
    /// margin on the left where `width` is odd, on the right where it is
    /// even. Text as wide as that already is left as it is.
    ///
    /// ```jinja
    /// {{ "ab"|center(6) }} -> "  ab  "
    /// ```
    pub(crate) fn center(value: &Value, width: Option<i128>) -> Result<Value, Error> {
        ok!(crate::undefined::assert_defined(value));
        let text = ok!(text_of(value));
        ok!(fuel::walk(Walk::Read, text.len()));
        let width = width.unwrap_or(80);
        let length = text.chars().count();
        let margin = width.saturating_sub(i128::try_from(length).unwrap_or(i128::MAX));
        if margin <= 0 {
            return Ok(value.preserve_safety(text.into_owned()));
        }
        let margin = ok!(usize::try_from(margin)
            .ok()
            .filter(|margin| text.len().saturating_add(*margin) <= MAX_TEXT)
            .ok_or_else(too_long));
        // The width's own last bit, as Python takes it: a width that fits in
        // no usize is past the bound already.
        let odd = usize::from(width % 2 != 0);
        let left = margin / 2 + (margin & odd);
        let mut centred = String::with_capacity(text.len() + margin);
        centred.extend(std::iter::repeat_n(' ', left));
        centred.push_str(&text);
        centred.extend(std::iter::repeat_n(' ', margin - left));
        Ok(value.preserve_safety(centred))
    }

    /// A truth as Python takes one for a flag: `true` or `false`, and
    /// anything else by whether it is empty or nought -- `default` where it
    /// is not given.
    fn flag(given: Given, default: bool) -> Result<bool, Error> {
        given
            .0
            .map_or(Ok(default), |value| crate::undefined::is_true(&value))
    }

    /// A count or a width as Python takes one where it only compares it: a
    /// whole number -- a truth among them -- or a float, which a slice
    /// refuses where it comes to one.
    #[derive(Clone, Copy)]
    enum Measure {
        Whole(i128),
        Fraction(f64),
    }

    impl Measure {
        fn of(given: Given, default: i128) -> Result<Measure, Error> {
            let Some(value) = given.0 else {
                return Ok(Measure::Whole(default));
            };
            match value.0 {
                ValueRepr::F64(x) => Ok(Measure::Fraction(x)),
                _ => i128::try_from(value).map(Measure::Whole),
            }
        }

        fn as_f64(self) -> f64 {
            match self {
                Measure::Whole(n) => numeric::float(n),
                Measure::Fraction(x) => x,
            }
        }

        /// The whole number a slice takes, or Python's refusal of a float.
        fn whole(self) -> Result<i128, Error> {
            match self {
                Measure::Whole(n) => Ok(n),
                Measure::Fraction(_) => Err(Error::new(
                    ErrorKind::InvalidOperation,
                    "slice indices must be integers",
                )),
            }
        }

        /// Whether `self` is at most `other`, both as Python compares them.
        fn at_most(self, other: Measure) -> bool {
            match (self, other) {
                (Measure::Whole(a), Measure::Whole(b)) => a <= b,
                (a, b) => a.as_f64() <= b.as_f64(),
            }
        }

        fn plus(self, other: Measure) -> Measure {
            match (self, other) {
                (Measure::Whole(a), Measure::Whole(b)) => Measure::Whole(a.saturating_add(b)),
                (a, b) => Measure::Fraction(a.as_f64() + b.as_f64()),
            }
        }
    }

    /// The text cut to `length` characters -- 255 unless given -- and `end`
    /// -- `...` unless given -- in place of what was cut: at the last space
    /// before the cut, or with `killwords` right at it. A value no more than
    /// `leeway` -- 5 unless given -- longer than `length` is left as it is,
    /// a list among them.
    ///
    /// ```jinja
    /// {{ "foo bar baz qux"|truncate(9) }} -> "foo..."
    /// {{ "foo bar baz qux"|truncate(9, true) }} -> "foo ba..."
    /// ```
    pub(crate) fn truncate(
        value: &Value,
        length: Given,
        killwords: Given,
        end: Given,
        leeway: Given,
    ) -> Result<Value, Error> {
        let length = ok!(Measure::of(length, 255));
        let leeway = ok!(Measure::of(leeway, 5));
        let end = end.0.unwrap_or_else(|| Value::from("..."));
        let end_length =
            Measure::Whole(i128::try_from(ok!(super::builtins::length(&end))).unwrap_or(i128::MAX));
        if !end_length.at_most(length) {
            return Err(Error::new(
                ErrorKind::InvalidOperation,
                "expected length >= len(end)",
            ));
        }
        if !Measure::Whole(0).at_most(leeway) {
            return Err(Error::new(
                ErrorKind::InvalidOperation,
                "expected leeway >= 0",
            ));
        }
        let size = i128::try_from(ok!(super::builtins::length(value))).unwrap_or(i128::MAX);
        if Measure::Whole(size).at_most(length.plus(leeway)) {
            return Ok(value.clone());
        }
        let killwords = ok!(flag(killwords, false));
        let keep = ok!(length.whole()).saturating_sub(ok!(end_length.whole()));
        let (Some(text), Some(end_text)) = (value.as_str(), end.as_str()) else {
            return Err(Error::new(
                ErrorKind::InvalidOperation,
                "truncate cuts text, and adds text to it",
            ));
        };
        let keep = usize::try_from(keep).unwrap_or(usize::MAX);
        let cut = text
            .char_indices()
            .nth(keep)
            .map_or(text, |(at, _)| &text[..at]);
        let kept = if killwords {
            cut
        } else {
            cut.rsplit_once(' ').map_or(cut, |(before, _)| before)
        };
        // Text marked safe on either side makes markup of both, the other
        // side escaped, as markupsafe adds to its `Markup`.
        Ok(match (value.is_safe(), end.is_safe()) {
            (false, false) => Value::from(format!("{kept}{end_text}")),
            (true, true) => Value::from_safe_string(format!("{kept}{end_text}")),
            (true, false) => Value::from_safe_string(format!("{kept}{}", html_escaped(end_text))),
            (false, true) => Value::from_safe_string(format!("{}{end_text}", html_escaped(kept))),
        })
    }

    /// The text wrapped at `width` characters -- 79 unless given -- each
    /// line of it apart, as Python's `textwrap` wraps it, and the lines
    /// joined by `wrapstring`, a line break unless given. A word too long
    /// for a line is broken unless `break_long_words` is false -- after a
    /// hyphen in it where one fits, unless `break_on_hyphens` is false.
    ///
    /// ```jinja
    /// {{ "foo bar baz"|wordwrap(7) }} -> "foo bar\nbaz"
    /// ```
    pub(crate) fn wordwrap(
        value: &Value,
        width: Given,
        break_long_words: Given,
        wrapstring: Option<StringInput<'_>>,
        break_on_hyphens: Given,
    ) -> Result<Value, Error> {
        ok!(crate::undefined::assert_defined(value));
        let Some(text) = value.as_str() else {
            return Err(Error::new(
                ErrorKind::InvalidOperation,
                "wordwrap wraps text",
            ));
        };
        let width = ok!(Measure::of(width, 79));
        // Python cuts a word at its hyphens where the flag is `True` itself;
        // it asks the flags' truth only where a word is too long for a line.
        let hyphen_chunks = break_on_hyphens
            .0
            .as_ref()
            .is_none_or(|flag| matches!(flag.0, ValueRepr::Bool(true)));
        let break_long_words = flag(break_long_words, true);
        let hyphen_breaks = flag(break_on_hyphens, true);
        let (joiner, safe) = wrapstring
            .as_ref()
            .map_or(("\n", false), |joiner| (joiner.as_str(), joiner.is_safe()));
        ok!(fuel::walk(Walk::Transformed, text.len()));
        // As long as the text, which lines joined by a line break are.
        let mut wrapped = String::with_capacity(text.len().min(MAX_TEXT));
        for (paragraphs, paragraph) in crate::splitting::split_lines(text).enumerate() {
            if width.at_most(Measure::Whole(0)) {
                return Err(Error::new(
                    ErrorKind::InvalidOperation,
                    "invalid width (must be > 0)",
                ));
            }
            // A float width is compared as its whole part, as every length
            // is whole; a word broken at one is refused, as Python slices.
            let settings = crate::textwrap::Settings {
                width: match width {
                    Measure::Whole(n) => usize::try_from(n).unwrap_or(usize::MAX),
                    Measure::Fraction(x) => {
                        usize::try_from(numeric::truncate(x).unwrap_or(i128::MAX))
                            .unwrap_or(usize::MAX)
                    }
                },
                fraction: matches!(width, Measure::Fraction(_)),
                break_long_words: break_long_words.as_ref().ok().copied(),
                hyphen_chunks,
                hyphen_breaks: hyphen_breaks.as_ref().ok().copied(),
            };
            // Each paragraph's lines joined, and the paragraphs joined, by
            // the same text: one join over every line, but that a paragraph
            // with no lines is still one, and joined.
            let mut laid = 0_usize;
            for line in crate::textwrap::wrap(paragraph, &settings) {
                let line = match line {
                    Ok(line) => line,
                    Err(crate::textwrap::Refused::Fraction) => {
                        return Err(Error::new(
                            ErrorKind::InvalidOperation,
                            "slice indices must be integers",
                        ));
                    }
                    Err(crate::textwrap::Refused::BreakLongWords) => {
                        return break_long_words.map(Value::from);
                    }
                    Err(crate::textwrap::Refused::BreakOnHyphens) => {
                        return hyphen_breaks.map(Value::from);
                    }
                };
                if paragraphs > 0 || laid > 0 {
                    ok!(push_bounded(&mut wrapped, joiner));
                }
                // Lines joined by markup are escaped, as `Markup.join` does.
                if safe {
                    ok!(push_bounded(&mut wrapped, &html_escaped(line)));
                } else {
                    ok!(push_bounded(&mut wrapped, line));
                }
                laid += 1;
            }
            if laid == 0 && paragraphs > 0 {
                ok!(push_bounded(&mut wrapped, joiner));
            }
        }
        Ok(if safe {
            Value::from_safe_string(wrapped)
        } else {
            Value::from(wrapped)
        })
    }

    /// How many words the value's text has: runs of what Python's `\w`
    /// matches -- letters, digits and numerals of every script, and `_`.
    ///
    /// ```jinja
    /// {{ "two words"|wordcount }} -> 2
    /// ```
    pub(crate) fn wordcount(value: &Value) -> Result<Value, Error> {
        ok!(crate::undefined::assert_defined(value));
        let text = ok!(text_of(value));
        ok!(fuel::walk(Walk::Read, text.len()));
        let mut count = 0_usize;
        let mut inside = false;
        for c in text.chars() {
            let word = crate::unicode::is_word(c);
            count += usize::from(word && !inside);
            inside = word;
        }
        Ok(Value::from(count))
    }

    /// Text quoted for a URL as Python's `urllib` quotes it, in UTF-8: every
    /// byte but ASCII's letters, digits and `_.-~` as `%` and two digits --
    /// and in text `/` kept, for a path. A table or a list of pairs is a
    /// query: `key=value` apart by `&`, a space as `+` and `/` quoted.
    ///
    /// ```jinja
    /// {{ "a b/c"|urlencode }} -> "a%20b/c"
    /// {{ {"q": "a b"}|urlencode }} -> "q=a+b"
    /// ```
    pub(crate) fn urlencode(value: &Value) -> Result<Value, Error> {
        ok!(crate::undefined::assert_defined(value));
        if let Some(text) = value.as_str() {
            return url_quoted(text, false).map(Value::from);
        }
        let pairs: Vec<(Value, Value)> = match &value.0 {
            ValueRepr::Object(object) if object.repr() == ObjectRepr::Map => {
                object.try_iter_pairs().into_iter().flatten().collect()
            }
            // The silent undefined is Jinja2's lenient one, which iterates
            // as nothing.
            ValueRepr::Undefined(_) => Vec::new(),
            ValueRepr::Object(object)
                if matches!(object.repr(), ObjectRepr::Seq | ObjectRepr::Iterable) =>
            {
                let mut pairs = Vec::new();
                for item in ok!(gone_through(value)) {
                    let both = ok!(collect_bounded(ok!(crate::undefined::try_iter(&item))));
                    let [key, value] = <[Value; 2]>::try_from(both).map_err(|both| {
                        Error::new(
                            ErrorKind::InvalidOperation,
                            format!("a query is made of pairs, and this item has {}", both.len()),
                        )
                    })?;
                    pairs.push((key, value));
                }
                pairs
            }
            _ => return url_quoted(&ok!(text_of(value)), false).map(Value::from),
        };
        let mut query = String::new();
        for (index, (key, value)) in pairs.iter().enumerate() {
            // Python writes each as text, which an undefined one refuses.
            ok!(crate::undefined::assert_defined(key));
            ok!(crate::undefined::assert_defined(value));
            if index > 0 {
                ok!(push_bounded(&mut query, "&"));
            }
            ok!(push_bounded(
                &mut query,
                &ok!(url_quoted(&ok!(text_of(key)), true))
            ));
            ok!(push_bounded(&mut query, "="));
            ok!(push_bounded(
                &mut query,
                &ok!(url_quoted(&ok!(text_of(value)), true))
            ));
        }
        Ok(Value::from(query))
    }

    /// Text as Python's `urllib.parse.quote` writes it: `/` kept but for a
    /// query, where a space is `+`.
    fn url_quoted(text: &str, query: bool) -> Result<String, Error> {
        ok!(fuel::walk(Walk::Transformed, text.len()));
        let mut quoted = String::with_capacity(text.len());
        for byte in text.bytes() {
            match byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-' | b'~' => {
                    quoted.push(char::from(byte));
                }
                b'/' if !query => quoted.push('/'),
                b' ' if query => quoted.push('+'),
                _ => {
                    let _ = write!(quoted, "%{byte:02X}");
                }
            }
            if quoted.len() > MAX_TEXT {
                return Err(too_long());
            }
        }
        Ok(quoted)
    }

    /// A number of bytes as people read it: `1 Byte`, `512 Bytes`, `13.0 kB`
    /// or, with `binary`, `13.0 KiB` -- one digit after the point, as
    /// Jinja2 writes it, past `YB` too.
    ///
    /// ```jinja
    /// {{ 1500|filesizeformat }} -> "1.5 kB"
    /// {{ 1536|filesizeformat(true) }} -> "1.5 KiB"
    /// ```
    pub(crate) fn filesizeformat(value: &Value, binary: Given) -> Result<Value, Error> {
        let bytes = match &value.0 {
            ValueRepr::Bool(truth) => f64::from(u8::from(*truth)),
            ValueRepr::String(text, _) => ok!(as_size(text)),
            ValueRepr::SmallStr(text) => ok!(as_size(text.as_str())),
            _ if value.kind() == ValueKind::Number => as_f64(value).unwrap_or(f64::NAN),
            _ => {
                return Err(Error::new(
                    ErrorKind::InvalidOperation,
                    "filesizeformat takes a number, or text that is one",
                ));
            }
        };
        let binary = ok!(flag(binary, false));
        let base: u32 = if binary { 1024 } else { 1000 };
        let prefixes: [&str; 8] = if binary {
            ["KiB", "MiB", "GiB", "TiB", "PiB", "EiB", "ZiB", "YiB"]
        } else {
            ["kB", "MB", "GB", "TB", "PB", "EB", "ZB", "YB"]
        };
        #[expect(clippy::float_cmp, reason = "exactly one, as Python asks")]
        let one = bytes == 1.0;
        if one {
            return Ok(Value::from("1 Byte"));
        }
        if bytes < f64::from(base) {
            // Python's `int()` of it: toward nought, and refused past what
            // an integer holds -- an infinity, or more than 128 bits here.
            return numeric::truncate(bytes)
                .map(|whole| Value::from(format!("{whole} Bytes")))
                .ok_or_else(|| {
                    Error::new(
                        ErrorKind::InvalidOperation,
                        "the number of bytes is past what an integer holds",
                    )
                });
        }
        let mut unit = u128::from(base);
        let mut prefix = prefixes[0];
        for candidate in prefixes {
            unit *= u128::from(base);
            prefix = candidate;
            if below(bytes, unit) {
                break;
            }
        }
        let scaled = f64::from(base) * bytes / numeric::float_of_u128(unit);
        Ok(Value::from(format!("{} {prefix}", one_decimal(scaled))))
    }

    /// Text as Python's `float()` reads it, for a size.
    fn as_size(text: &str) -> Result<f64, Error> {
        numeric::parse_float(text).ok_or_else(|| {
            Error::new(
                ErrorKind::InvalidOperation,
                "could not convert the text to a float",
            )
        })
    }

    /// Whether `x` -- no less than a unit's base here, or not a number -- is
    /// less than `n` exactly, as Python compares a float with an integer: not
    /// with the float nearest `n`, which can be larger.
    fn below(x: f64, n: u128) -> bool {
        // Below 2^128 the float is less than an integer just where its whole
        // part is; past that, or not a number, it is less than none.
        numeric::truncate_unsigned(x).is_some_and(|whole| whole < n)
    }

    /// A float with one digit after the point, as Python's `.1f` writes it:
    /// rounded half to even on its exact value, and the three that are no
    /// number in Python's words.
    fn one_decimal(x: f64) -> String {
        if x.is_nan() {
            "nan".to_owned()
        } else if x.is_infinite() {
            if x < 0.0 { "-inf" } else { "inf" }.to_owned()
        } else {
            format!("{x:.1}")
        }
    }

    /// The value's text with its comments and tags taken out, its
    /// whitespace -- Python's -- as single spaces, and its character
    /// references read: markupsafe's `striptags`, as Jinja2 calls it.
    ///
    /// ```jinja
    /// {{ "<p>a &amp;  <b>b</b></p>"|striptags }} -> "a & b"
    /// ```
    pub(crate) fn striptags(value: &Value) -> Result<Value, Error> {
        ok!(crate::undefined::assert_defined(value));
        let text = ok!(text_of(value));
        ok!(fuel::walk(Walk::Transformed, text.len()));
        let bare = without_tags(&without_comments(&text));
        let mut spaced = String::with_capacity(bare.len());
        for word in bare
            .split(crate::unicode::is_space)
            .filter(|word| !word.is_empty())
        {
            if !spaced.is_empty() {
                spaced.push(' ');
            }
            spaced.push_str(word);
        }
        let read = crate::html::unescape(&spaced);
        if read.len() > MAX_TEXT {
            return Err(too_long());
        }
        Ok(Value::from(read))
    }

    /// `text` without its comments, as markupsafe takes them out: the first
    /// `<!--` each time, to the first `-->` from where it starts, until one
    /// has no end. markupsafe looks from the start again each time; taking a
    /// comment out can only make a new one start in the last characters
    /// before it, so that is where this looks, reading the text once.
    fn without_comments(text: &str) -> String {
        const OPEN: &str = "<!--";
        const CLOSE: &str = "-->";
        let mut kept = String::with_capacity(text.len());
        let mut rest = text;
        loop {
            // A comment that taking the last one out made: its start is in
            // what was kept, and the rest of it is where the text goes on.
            let made = (kept.len().saturating_sub(OPEN.len() - 1)..kept.len())
                .filter(|&at| kept.is_char_boundary(at))
                .find(|&at| {
                    let head = &kept[at..];
                    OPEN.starts_with(head) && rest.starts_with(&OPEN[head.len()..])
                });
            let head = if let Some(at) = made {
                kept.split_off(at)
            } else {
                let Some(start) = rest.find(OPEN) else {
                    break;
                };
                kept.push_str(&rest[..start]);
                rest = &rest[start..];
                String::new()
            };
            // Where the comment that starts with `head` ends, in `rest`.
            let across = (0..head.len()).find(|&at| {
                CLOSE.starts_with(&head[at..]) && rest.starts_with(&CLOSE[head.len() - at..])
            });
            let end = if let Some(at) = across {
                CLOSE.len() - (head.len() - at)
            } else if let Some(at) = rest.find(CLOSE) {
                at + CLOSE.len()
            } else {
                kept.push_str(&head);
                break;
            };
            rest = &rest[end..];
        }
        kept.push_str(rest);
        kept
    }

    /// `text` without its tags, as markupsafe takes them out: the first `<`
    /// each time, to the first `>` after it, until one has no end. What is
    /// before a tag has no `<`, so the next is always after it.
    fn without_tags(text: &str) -> String {
        let mut kept = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(start) = rest.find('<') {
            let Some(end) = rest[start..].find('>') else {
                break;
            };
            kept.push_str(&rest[..start]);
            rest = &rest[start + end + 1..];
        }
        kept.push_str(rest);
        kept
    }

    /// A table as HTML's or XML's attributes: `key="value"`, each value
    /// escaped unless it is safe, apart by spaces, with a space before them
    /// unless `autospace` is false -- leaving out each whose value is none
    /// or undefined, and refusing a key with a space, `/`, `>` or `=` in it.
    /// Markup where the template escapes, as Jinja2 makes it.
    ///
    /// ```jinja
    /// <ul{{ {"class": "list", "id": none}|xmlattr }}> -> <ul class="list">
    /// ```
    pub(crate) fn xmlattr(state: &State, value: &Value, autospace: Given) -> Result<Value, Error> {
        ok!(crate::undefined::assert_defined(value));
        let pairs: Vec<(Value, Value)> = match &value.0 {
            ValueRepr::Object(object) if object.repr() == ObjectRepr::Map => {
                object.try_iter_pairs().into_iter().flatten().collect()
            }
            _ => {
                return Err(Error::new(
                    ErrorKind::InvalidOperation,
                    "xmlattr makes attributes of a table",
                ));
            }
        };
        let mut attributes = String::new();
        for (key, item) in &pairs {
            if item.is_none() || item.is_undefined() {
                continue;
            }
            let Some(name) = key.as_str() else {
                return Err(Error::new(
                    ErrorKind::InvalidOperation,
                    "an attribute's name is text",
                ));
            };
            if name.contains(|c: char| {
                c.is_ascii_whitespace() || matches!(c, '\u{b}' | '/' | '>' | '=')
            }) {
                return Err(Error::new(
                    ErrorKind::InvalidOperation,
                    format!("Invalid character in attribute name: {name:?}"),
                ));
            }
            if !attributes.is_empty() {
                ok!(push_bounded(&mut attributes, " "));
            }
            ok!(push_bounded(
                &mut attributes,
                &ok!(escape_html(key)).to_string()
            ));
            ok!(push_bounded(&mut attributes, "=\""));
            ok!(push_bounded(
                &mut attributes,
                &ok!(escape_html(item)).to_string()
            ));
            ok!(push_bounded(&mut attributes, "\""));
        }
        // Asked before whether there is anything, as Python's `and` asks.
        let autospace = ok!(flag(autospace, true));
        if autospace && !attributes.is_empty() {
            attributes.insert(0, ' ');
        }
        Ok(if state.auto_escape() == AutoEscape::None {
            Value::from(attributes)
        } else {
            Value::from_safe_string(attributes)
        })
    }

    /// The value's text escaped for HTML even where it is safe: text marked
    /// safe is escaped again, as Jinja2's `forceescape` does.
    ///
    /// ```jinja
    /// {{ "<b>"|safe|forceescape }} -> "&lt;b&gt;"
    /// ```
    pub(crate) fn forceescape(value: &Value) -> Result<Value, Error> {
        ok!(crate::undefined::assert_defined(value));
        let escaped = html_escaped(&ok!(text_of(value)));
        if escaped.len() > MAX_TEXT {
            return Err(too_long());
        }
        Ok(Value::from_safe_string(escaped))
    }

    /// The value as JSON, safe inside a page: Python's `json.dumps` with the
    /// keys sorted, every character past ASCII escaped and `<`, `>`, `&`
    /// and `'` escaped too -- laid out over lines with `indent`, a number of
    /// spaces or the text itself, at each level.
    ///
    /// ```jinja
    /// <script>const config = {{ config|tojson }};</script>
    /// ```
    pub(crate) fn tojson(value: &Value, indent: Given) -> Result<Value, Error> {
        // Text is written before an indentation is looked at, as Python's
        // `json` writes it: any indentation goes with it.
        let indent = match indent.0 {
            None => None,
            _ if value.kind() == ValueKind::String => None,
            Some(indent) if indent.is_none() => None,
            Some(indent) => Some(ok!(json_indent(&indent))),
        };
        Ok(Value::from_safe_string(ok!(crate::json::dumps(
            value,
            indent.as_deref()
        ))))
    }

    /// An indentation as Python's `json` takes it: text as itself, and a
    /// number -- a truth among them -- as that many spaces, none where it is
    /// not more than nought.
    fn json_indent(indent: &Value) -> Result<String, Error> {
        if let Some(text) = indent.as_str() {
            return Ok(text.to_owned());
        }
        let spaces = match indent.0 {
            ValueRepr::Bool(truth) => i128::from(truth),
            ValueRepr::I64(n) => i128::from(n),
            ValueRepr::U64(n) => i128::from(n),
            ValueRepr::I128(n) => n.0,
            ValueRepr::U128(n) => i128::try_from(n.0).unwrap_or(i128::MAX),
            _ => {
                return Err(Error::new(
                    ErrorKind::InvalidOperation,
                    "an indentation is a number of spaces, or text",
                ));
            }
        };
        // Python repeats the space an index-sized number of times, and
        // refuses a number no index holds -- a negative one too.
        if i64::try_from(spaces).is_err() {
            return Err(Error::new(
                ErrorKind::InvalidOperation,
                "an indentation is past what an index holds",
            ));
        }
        let spaces = usize::try_from(spaces.max(0)).unwrap_or(usize::MAX);
        if spaces > MAX_TEXT {
            return Err(too_long());
        }
        Ok(" ".repeat(spaces))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use crate::{Enumerator, Environment, Error, ErrorKind, Object, ObjectRepr, Value};

    fn render_with(
        environment: &Environment<'_>,
        template: &str,
        context: Value,
    ) -> Result<String, Error> {
        let template = environment.template_from_named_str("filters", template)?;
        let mut out = Vec::new();
        template.render_to_write(context, &mut out)?;
        Ok(String::from_utf8_lossy(&out).into_owned())
    }

    fn refused(environment: &Environment<'_>, template: &str, context: Value) -> Error {
        match render_with(environment, template, context) {
            Ok(text) => panic!("{template} rendered to {text:?}"),
            Err(error) => error,
        }
    }

    /// A value holding an error -- which only a caller's context hands a
    /// template, inside a list, as a name holding one is refused where it is
    /// looked up -- fails `int` and `float` with that error, not with their
    /// default: it is no text or number they cannot read, but a failure.
    ///
    /// Technique: partition. Oracle: specification.
    #[test]
    fn a_value_holding_an_error_fails_int_and_float_with_its_error() {
        let broken = Value::from(Error::new(ErrorKind::InvalidOperation, "broken on purpose"));
        let context: Value = [("list", Value::from(vec![broken]))].into_iter().collect();
        for template in [
            "{{ (list|first)|int }}",
            "{{ (list|first)|int(7) }}",
            "{{ (list|first)|float }}",
            "{{ (list|first)|float(7.5) }}",
        ] {
            let error = refused(&Environment::new(), template, context.clone());
            assert_eq!(error.kind(), ErrorKind::InvalidOperation, "{template}");
            assert_eq!(error.detail(), Some("broken on purpose"), "{template}");
        }
    }

    /// An object whose items are there until it is told otherwise.
    #[derive(Debug)]
    struct Fickle(Arc<AtomicBool>);

    impl Object for Fickle {
        fn repr(self: &Arc<Self>) -> ObjectRepr {
            ObjectRepr::Iterable
        }

        fn enumerate(self: &Arc<Self>) -> Enumerator {
            // Ordering: Relaxed -- the switch is set and read on the one thread that renders the
            // template; it publishes no data.
            if self.0.load(Ordering::Relaxed) {
                Enumerator::Values(vec![Value::from(1)])
            } else {
                Enumerator::NonEnumerable
            }
        }
    }

    /// A zip goes through its values anew each time: one that was iterable
    /// when the zip was made and is no longer -- an object of the caller's
    /// own can be that -- fails the zip with its error, first value or
    /// other, as it fails a chain.
    ///
    /// Technique: state-transition (iterable, then not). Oracle:
    /// specification.
    #[test]
    fn a_zip_whose_value_stopped_being_iterable_fails_with_its_error() {
        for (template, zipped) in [
            ("{% set z = o|zip([2]) %}", "[1, 2]"),
            ("{% set z = [2]|zip(o) %}", "[2, 1]"),
        ] {
            let once = format!("{template}{{% for t in z %}}{{{{ t }}}}{{% endfor %}}");
            let again = format!(
                "{template}{{% set stopped = o|stop %}}{{% for t in z %}}{{{{ t }}}}{{% endfor %}}"
            );
            let iterable = Arc::new(AtomicBool::new(true));
            let switch = Arc::clone(&iterable);
            let mut environment = Environment::new();
            environment.add_filter("stop", move |value| {
                // Ordering: Relaxed -- the switch is set and read on the one thread that renders
                // the template; it publishes no data.
                switch.store(false, Ordering::Relaxed);
                value
            });
            let context: Value = [("o", Value::from_object(Fickle(iterable)))]
                .into_iter()
                .collect();
            assert_eq!(
                render_with(&environment, &once, context.clone())
                    .map_err(|error| atomos_error::said(&error)),
                Ok(zipped.to_owned()),
                "{template}"
            );
            let error = refused(&environment, &again, context);
            assert_eq!(error.kind(), ErrorKind::InvalidOperation, "{template}");
            assert_eq!(
                error.detail(),
                Some("iterator is not iterable"),
                "{template}"
            );
        }
    }
}
