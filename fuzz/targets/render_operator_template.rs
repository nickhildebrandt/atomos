// SPDX-License-Identifier: Apache-2.0

//! atomos's own layer over the template engine (§7: every parser boundary;
//! M0.17): a file's template, rendered against a value of every kind -- text
//! with a line break, a colon and quotes among them. A name nobody set is an
//! error, said with the place and the names there are; each rendering ends in
//! text or in an error. `render_template` fuzzes the engine beneath; this,
//! what atomos adds.
//!
//! Checksums: none.

use atomos_template::{Context, Value, render};

/// A value of every kind the layer takes.
fn context() -> Context {
    let table = [
        ("k".to_owned(), Value::from("v")),
        ("n".to_owned(), Value::from(-3_i64)),
    ]
    .into_iter()
    .collect();
    Context::new()
        .with("s", "text: with # a colon\nand a \"line\" more")
        .with("n", 42_i64)
        .with("f", 0.1_f64)
        .with("t", true)
        .with(
            "l",
            Value::List(vec![
                Value::from(1_i64),
                Value::from("a"),
                Value::from(2.5_f64),
            ]),
        )
        .with("m", Value::Table(table))
}

/// One run: the bytes as a template, rendered.
fn exercise(data: &[u8], context: &Context) {
    if let Ok(source) = std::str::from_utf8(data) {
        let _ = render("input", source, context);
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    let context = context();
    afl::fuzz!(|data: &[u8]| {
        exercise(data, &context);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("render_operator_template: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data, &context());
}
