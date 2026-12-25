// SPDX-License-Identifier: Apache-2.0

//! A template, compiled and rendered (§7: every parser boundary): any text at
//! all, against a context that holds a value of every kind. It renders or it
//! is refused -- a panic is the finding -- and it renders the same twice: a
//! step's cache key is the text its template renders to (§13), and a render
//! that answered differently twice would be a key that changes for nothing.
//!
//! The fuel is lower than a build's, so that one input is milliseconds and
//! AFL gets through millions of them; the bounds on text and lists are the
//! engine's own and hold at any fuel.
//!
//! Checksums: none.

use atomos_jinja::{Environment, Value};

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

fn render(environment: &Environment<'_>, source: &str) -> Result<String, String> {
    let template = environment
        .template_from_named_str("fuzz", source)
        .map_err(|error| error.to_string())?;
    let mut out = Vec::new();
    template
        .render_to_write(context(), &mut out)
        .map_err(|error| error.to_string())?;
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// One run: the text as a template, rendered twice.
fn exercise(data: &[u8]) {
    let Ok(source) = std::str::from_utf8(data) else {
        return;
    };
    let mut environment = Environment::new();
    environment.set_fuel(100_000);
    let first = render(&environment, source);
    let second = render(&environment, source);
    assert_eq!(first, second, "the template rendered differently twice");
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("render_template: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
