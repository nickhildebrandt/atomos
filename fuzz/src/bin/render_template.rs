// SPDX-License-Identifier: Apache-2.0

//! A template, compiled and rendered (§7: every parser boundary): any text at
//! all, against a context that holds a value of every kind. It renders or it
//! is refused -- a panic is the finding, and so is a refusal that is the
//! engine's own defect (`ErrorKind::Defect`: one of its parts broke a rule of
//! another's, which no template can cause) -- and it renders the same twice: a
//! step's cache key is the text its template renders to (§13), and a render
//! that answered differently twice would be a key that changes for nothing.
//!
//! The input's first byte chooses the escaping: odd, every template is HTML,
//! as the website renders (`Environment::set_html_escaped`); even, nothing is
//! escaped but in an `autoescape` block, as a configuration renders. The rest
//! is the template.
//!
//! It runs on the fuzz workspace's one fixed stack of 512 KiB (C-FUZZ-1): a
//! nesting the engine fails to bound overflows it within a few thousand
//! levels, an input of some kilobytes -- where on a main thread's 8 MiB it
//! took a hundred thousand, 1.7 MB, past AFL's largest input of 1 MB, which
//! is how an unbounded `elif` chain went unfound (archreview r30). The
//! deepest nesting the bounds allow needs at most 368 KiB in the
//! `replay` stage's build and 460 KiB in AFL's, with the engine optimised
//! as both optimise it (`fuzz/Cargo.toml`; measurement 0546); AddressSanitizer's
//! build, whose frames are some 35 times larger, runs on 16 MiB.
//!
//! The fuel is lower than a build's, so that one input is milliseconds and
//! AFL gets through millions of them; the bounds on text and lists are the
//! engine's own and hold at any fuel.
//!
//! Verifies: REQ-TEMPLATE-6. Technique: fuzz. Oracle: invariant.
//!
//! Its seeds `at-the-depth-bound-*` nest each construct to the tree's bound
//! of 1,000 levels, or to the parser's recursion of 150.
//!
//! Checksums: none.

use atomos_jinja::{Environment, Error, ErrorKind, Value};

/// A value of each kind a template meets: text, numbers of every size, a
/// truth, none, a list and a table that nest.
fn context() -> Value {
    let list = Value::from(vec![
        Value::from(1),
        Value::from("a"),
        Value::from(vec![2.5]),
    ]);
    let table: Value = [
        ("k", Value::from("v")),
        ("n", Value::from(-3)),
        ("l", list.clone()),
    ]
    .into_iter()
    .map(|(key, value)| (Value::from(key), value))
    .collect();
    [
        ("s", Value::from("text with <b>&</b>")),
        ("n", Value::from(42)),
        ("f", Value::from(0.1)),
        ("big", Value::from(u128::MAX)),
        ("t", Value::from(true)),
        ("z", Value::from(())),
        ("l", list),
        ("m", table),
    ]
    .into_iter()
    .map(|(key, value)| (Value::from(key), value))
    .collect()
}

/// A refusal the template causes, as it prints: never the engine's own
/// defect, which is a finding as a panic is.
fn refusal(error: &Error) -> String {
    assert_ne!(
        error.kind(),
        ErrorKind::Defect,
        "the engine broke a rule of its own: {}",
        atomos_error::said(error)
    );
    error.to_string()
}

fn render(environment: &Environment<'_>, source: &str) -> Result<String, String> {
    let template = environment
        .template_from_named_str("fuzz", source)
        .map_err(|error| refusal(&error))?;
    let mut out = Vec::new();
    template
        .render_to_write(context(), &mut out)
        .map_err(|error| refusal(&error))?;
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// One run: the escaping the first byte chooses, and the rest as a template,
/// rendered twice.
fn exercise(data: &[u8]) {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let Ok(source) = std::str::from_utf8(rest) else {
        return;
    };
    let mut environment = Environment::new();
    environment.set_fuel(100_000);
    if mode % 2 == 1 {
        environment.set_html_escaped();
    }
    let first = render(&environment, source);
    let second = render(&environment, source);
    assert_eq!(first, second, "the template rendered differently twice");
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
