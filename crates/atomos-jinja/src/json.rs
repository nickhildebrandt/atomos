// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A value as JSON, as Jinja2's `tojson` writes it: Python's `json.dumps`
//! with the keys of a table sorted and every character past ASCII escaped,
//! and then the characters HTML reads -- `<`, `>`, `&` and `'` -- escaped as
//! well, so that the JSON is safe inside a page or a script.

use std::fmt::Write as _;

use crate::bounds::{MAX_TEXT, too_long};
use crate::error::{Error, ErrorKind};
use crate::macros::ok;
use crate::value::{ObjectRepr, Value, ValueKind, ValueRepr};
use crate::vm::fuel::Walk;

/// `value` as JSON, laid out over lines and indented by `indent` at each
/// level where it is given, on one line where not.
///
/// # Errors
///
/// For what JSON has no form of -- a namespace, a loop, a function, an
/// undefined value -- for a table whose keys Python cannot sort or write as
/// keys, and for JSON longer than the engine makes text.
pub(crate) fn dumps(value: &Value, indent: Option<&str>) -> Result<String, Error> {
    let mut out = String::new();
    ok!(write(value, indent, 0, &mut out));
    if out.len() > MAX_TEXT {
        return Err(too_long());
    }
    Ok(out)
}

/// A value of the kind JSON has not.
fn not_serialisable(value: &Value) -> Error {
    let kind = match value.kind() {
        ValueKind::Undefined => "Undefined",
        _ => "this kind",
    };
    Error::new(
        ErrorKind::InvalidOperation,
        format!("Object of type {kind} is not JSON serializable"),
    )
}

fn write(value: &Value, indent: Option<&str>, level: usize, out: &mut String) -> Result<(), Error> {
    if out.len() > MAX_TEXT {
        return Err(too_long());
    }
    match value.0 {
        ValueRepr::None => out.push_str("null"),
        ValueRepr::Bool(truth) => out.push_str(if truth { "true" } else { "false" }),
        ValueRepr::F64(x) => float(x, out),
        ValueRepr::U64(_) | ValueRepr::I64(_) | ValueRepr::U128(_) | ValueRepr::I128(_) => {
            let _ = write!(out, "{value}");
        }
        ValueRepr::String(ref text, _) => string(text, out),
        ValueRepr::SmallStr(ref text) => string(text.as_str(), out),
        ValueRepr::Invalid(_) => return value.clone().validate().map(drop),
        ValueRepr::Undefined(_) => return Err(not_serialisable(value)),
        ValueRepr::Object(ref object) => match object.repr() {
            ObjectRepr::Map => {
                let entries: Vec<(Value, Value)> =
                    object.try_iter_pairs().into_iter().flatten().collect();
                ok!(sortable(entries.iter().map(|(key, _)| key)));
                return nested(
                    entries.iter(),
                    ('{', '}'),
                    indent,
                    level,
                    out,
                    |entry, level, out| {
                        let (key, item) = entry;
                        ok!(write_key(key, out));
                        out.push_str(": ");
                        write(item, indent, level, out)
                    },
                );
            }
            ObjectRepr::Seq | ObjectRepr::Iterable if object.enumerator_len().is_some() => {
                let items: Vec<Value> = object.try_iter().into_iter().flatten().collect();
                return nested(
                    items.iter(),
                    ('[', ']'),
                    indent,
                    level,
                    out,
                    |item, level, out| write(item, indent, level, out),
                );
            }
            _ => return Err(not_serialisable(value)),
        },
    }
    Ok(())
}

/// A list's items or a table's entries between `brackets`, each written by
/// `each`: apart by commas on one line, or one to a line, indented a level
/// further than the brackets, with `indent`. Nothing between them is `[]`.
fn nested<T>(
    items: impl ExactSizeIterator<Item = T>,
    (open, close): (char, char),
    indent: Option<&str>,
    level: usize,
    out: &mut String,
    each: impl Fn(T, usize, &mut String) -> Result<(), Error>,
) -> Result<(), Error> {
    out.push(open);
    if items.len() == 0 {
        out.push(close);
        return Ok(());
    }
    let line = |out: &mut String, level: usize| {
        if let Some(indent) = indent {
            out.push('\n');
            for _ in 0..level {
                for c in indent.chars() {
                    html_safe(c, out);
                }
            }
        }
    };
    for (index, item) in items.enumerate() {
        if index > 0 {
            out.push_str(if indent.is_some() { "," } else { ", " });
        }
        line(out, level + 1);
        ok!(each(item, level + 1, out));
    }
    line(out, level);
    out.push(close);
    Ok(())
}

/// A key as JSON writes it: text as itself, and a number, a truth or none
/// as the text of its JSON -- which is what Python allows a key to be.
fn write_key(key: &Value, out: &mut String) -> Result<(), Error> {
    match key.0 {
        ValueRepr::String(ref text, _) => string(text, out),
        ValueRepr::SmallStr(ref text) => string(text.as_str(), out),
        ValueRepr::None
        | ValueRepr::Bool(_)
        | ValueRepr::F64(_)
        | ValueRepr::U64(_)
        | ValueRepr::I64(_)
        | ValueRepr::U128(_)
        | ValueRepr::I128(_) => {
            let mut text = String::new();
            ok!(write(key, None, 0, &mut text));
            string(&text, out);
        }
        _ => {
            return Err(Error::new(
                ErrorKind::InvalidOperation,
                "keys must be str, int, float, bool or None",
            ));
        }
    }
    Ok(())
}

/// Whether Python can sort these keys, which it does before it writes them:
/// text with text, numbers and truths with each other, and one key alone
/// whatever it is.
fn sortable<'a>(keys: impl ExactSizeIterator<Item = &'a Value>) -> Result<(), Error> {
    if keys.len() < 2 {
        return Ok(());
    }
    let kinds: Vec<ValueKind> = keys
        .map(|key| match key.kind() {
            ValueKind::Bool => ValueKind::Number,
            kind => kind,
        })
        .collect();
    let first = kinds[0];
    if matches!(first, ValueKind::String | ValueKind::Number)
        && kinds.iter().all(|&kind| kind == first)
    {
        Ok(())
    } else {
        Err(Error::new(
            ErrorKind::InvalidOperation,
            "'<' not supported between the keys of this table",
        ))
    }
}

/// A float as Python's JSON writes it: as `repr` does, and the three that
/// are no number as JavaScript names them.
fn float(x: f64, out: &mut String) {
    if x.is_nan() {
        out.push_str("NaN");
    } else if x.is_infinite() {
        out.push_str(if x < 0.0 { "-Infinity" } else { "Infinity" });
    } else {
        // Text takes all that is written to it.
        let _ = crate::printf::float_repr(x, out);
    }
}

/// Text as a JSON string with every character past ASCII escaped: Python's
/// `ensure_ascii`, a character past the first plane as two halves. Each
/// character is read on its own and may be escaped into six bytes or
/// twelve, and is paid for as such.
fn string(text: &str, out: &mut String) {
    crate::vm::fuel::walked(Walk::Transformed, text.len());
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            ' '..='~' => html_safe(c, out),
            c => {
                let mut halves = [0; 2];
                for &half in c.encode_utf16(&mut halves).iter() {
                    unit(half, out);
                }
            }
        }
    }
    out.push('"');
}

/// A character as it stands, but for the four of ASCII that HTML reads --
/// `<`, `>`, `&` and `'` -- which Jinja2's `htmlsafe_json_dumps` escapes after
/// Python wrote the JSON: they only stand inside a string, or an
/// indentation, which Python escapes as well.
fn html_safe(c: char, out: &mut String) {
    match c {
        '<' => out.push_str("\\u003c"),
        '>' => out.push_str("\\u003e"),
        '&' => out.push_str("\\u0026"),
        '\'' => out.push_str("\\u0027"),
        c => out.push(c),
    }
}

/// One UTF-16 unit escaped as JSON writes it: `\u` and four hexadecimal
/// digits in lower case.
fn unit(unit: u16, out: &mut String) {
    let _ = write!(out, "\\u{unit:04x}");
}

#[cfg(test)]
mod tests {
    use super::dumps;
    use crate::value::Value;
    use crate::{Environment, Error, ErrorKind};

    #[test]
    fn what_html_reads_is_escaped_in_an_indentation_as_in_a_string() {
        // Python's `htmlsafe_json_dumps(['<&'], indent="'>\u{e9}")`: the
        // indentation's four escaped as the string's are, and nothing else
        // of it.
        let list = Value::from(vec![Value::from("<&")]);
        assert_eq!(
            dumps(&list, Some("'>\u{e9}")).expect("JSON"),
            "[\n\\u0027\\u003e\u{e9}\"\\u003c\\u0026\"\n]"
        );
    }

    #[test]
    fn values_are_written_as_python_writes_them() {
        let list = Value::from(vec![
            Value::from(1),
            Value::from(1.5),
            Value::from(1e16),
            Value::from(()),
            Value::from(true),
            Value::from("a\"<\u{e9}\u{1f600}\n"),
        ]);
        assert_eq!(
            dumps(&list, None).expect("JSON"),
            "[1, 1.5, 1e+16, null, true, \"a\\\"\\u003c\\u00e9\\ud83d\\ude00\\n\"]"
        );
        assert_eq!(dumps(&Value::from(f64::NAN), None).expect("JSON"), "NaN");
        assert_eq!(
            dumps(
                &Value::from(vec![Value::from(1), Value::from(vec![Value::from(2)])]),
                Some("  ")
            )
            .expect("JSON"),
            "[\n  1,\n  [\n    2\n  ]\n]"
        );
        assert_eq!(
            dumps(&Value::from(Vec::<Value>::new()), Some("  ")).expect("JSON"),
            "[]"
        );
    }

    /// A value holding an error -- which only a caller's context hands a
    /// template, inside a list, as a name holding one is refused where it is
    /// looked up -- fails `tojson` with that error, alone or inside the
    /// list: it is no value JSON has no form of, but a failure.
    ///
    /// Technique: partition. Oracle: specification.
    #[test]
    fn a_value_holding_an_error_fails_tojson_with_its_error() {
        let broken = Value::from(Error::new(ErrorKind::InvalidOperation, "broken on purpose"));
        let list = Value::from(vec![Value::from(1), broken]);
        let context: Value = [("list", list)].into_iter().collect();
        let environment = Environment::new();
        for source in [
            "{{ (list|last)|tojson }}",
            "{{ list|tojson }}",
            "{{ list|tojson(2) }}",
        ] {
            let template = environment
                .template_from_named_str("json", source)
                .expect("compiled");
            let error = template
                .render_to_write(context.clone(), Vec::new())
                .expect_err("refused");
            assert_eq!(error.kind(), ErrorKind::InvalidOperation, "{source}");
            assert_eq!(error.detail(), Some("broken on purpose"), "{source}");
        }
    }
}
