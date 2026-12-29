// SPDX-License-Identifier: Apache-2.0
//
// From jaq-all 0.4.0's `src/load.rs` by Michael Faerber, under the MIT
// licence, whose notice is in this crate's ATTRIBUTION.md; adopted and
// changed for atomos as roadmap M24.46 records.

//! Follows `jaq-all`: `src/load.rs`; each place said as a line and a column by
//! atomos-text-location.
//!
//! What is said of a filter that does not load or compile: each error on a
//! line of its own, `error: <what> at <file>:<line>:<column>`, the line and
//! column counted in characters by atomos-text-location, atomos's one place
//! type, and a last line counting them, as jq ends its reports.

use atomos_text_location::Lines;

use crate::language::compile::{self, Undefined};
use crate::language::load::{self, MOST_DEPTH, lex, parse};

/// Says where `part`, a piece of `code`, stands in it: `file:line:column`.
fn place(code: &str, path: &str, part: &str) -> String {
    let start = load::span(code, part).start;
    let location = Lines::of(code).location(start);
    format!("{path}:{}:{}", location.line(), location.column())
}

/// The lines said of a filter that does not load.
pub(crate) fn loading(errors: &load::Errors<&str, &str>) -> String {
    let mut lines = Vec::new();
    for (file, error) in errors {
        let (code, path) = (file.code, file.path);
        match error {
            load::Error::Io(failures) => {
                for (module, why) in failures {
                    lines.push(format!(
                        "error: cannot load {module}: {why} at {}",
                        place(code, path, module)
                    ));
                }
            }
            load::Error::Lex(failures) => {
                for (expected, found) in failures {
                    lines.push(lexing(code, path, expected, found));
                }
            }
            load::Error::Parse(failures) => {
                for (expected, found) in failures {
                    if matches!(expected, parse::Expect::Shallower) {
                        lines.push(deep(code, path, found));
                        continue;
                    }
                    let found_text = if found.is_empty() {
                        "the end of the filter"
                    } else {
                        "an unexpected token"
                    };
                    lines.push(format!(
                        "error: expected {}, found {found_text} at {}",
                        expected.as_str(),
                        place(code, path, found)
                    ));
                }
            }
        }
    }
    counted(lines)
}

/// The line said of a lexical error.
fn lexing(code: &str, path: &str, expected: &lex::Expect<&str>, found: &str) -> String {
    if matches!(expected, lex::Expect::Shallower) {
        return deep(code, path, found);
    }
    // The text found, cut to its first character.
    let found = found
        .char_indices()
        .nth(1)
        .map_or(found, |(second, _)| &found[..second]);
    let found_text = if found.is_empty() {
        "the end of the filter".to_owned()
    } else {
        format!("'{found}'")
    };
    let unclosed = match expected {
        lex::Expect::Delim(open) => format!(", '{open}' unclosed at {}", place(code, path, open)),
        _ => String::new(),
    };
    format!(
        "error: expected {}, found {found_text} at {}{unclosed}",
        expected.as_str(),
        place(code, path, found)
    )
}

/// The line said of a filter nested past the bound, at `found`.
fn deep(code: &str, path: &str, found: &str) -> String {
    format!(
        "error: the filter nests deeper than {MOST_DEPTH} levels at {}",
        place(code, path, found)
    )
}

/// The lines said of a filter that does not compile.
pub(crate) fn compiling(errors: &compile::Errors<&str, &str>) -> String {
    let mut lines = Vec::new();
    for (file, failures) in errors {
        for (found, undefined) in failures {
            let what = match (*found, undefined) {
                ("reduce", Undefined::Filter(arity)) => {
                    format!("wrong number of arguments to reduce (expected 2, found {arity})")
                }
                ("foreach", Undefined::Filter(arity)) => {
                    format!("wrong number of arguments to foreach (expected 2 or 3, found {arity})")
                }
                (_, undefined) => format!("undefined {} {found}", undefined.as_str()),
            };
            lines.push(format!(
                "error: {what} at {}",
                place(file.code, file.path, found)
            ));
        }
    }
    counted(lines)
}

/// The lines, and a last one counting them.
fn counted(mut lines: Vec<String>) -> String {
    let count = lines.len();
    lines.push(format!(
        "{count} compile {}",
        if count == 1 { "error" } else { "errors" }
    ));
    lines.join("\njq: ")
}
