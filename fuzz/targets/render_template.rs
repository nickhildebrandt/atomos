// SPDX-License-Identifier: Apache-2.0

//! A template, compiled and rendered (§7: every parser boundary): any text at
//! all, against a context that holds a value of every kind. It renders or it
//! is refused -- a panic is the finding -- and it renders the same twice: a
//! step's cache key is the text its template renders to (§13), and a render
//! that answered differently twice would be a key that changes for nothing.
//!
//! The input's first byte chooses the escaping: odd, every template is HTML,
//! as the website renders (`Environment::set_html_escaped`); even, nothing is
//! escaped but in an `autoescape` block, as a configuration renders. The rest
//! is the template.
//!
//! It runs on a thread of its own with a small stack, [`STACK`]: a nesting
//! the parser fails to bound overflows it within a few thousand levels, an
//! input of some kilobytes -- where on a main thread's 8 MiB it took a
//! hundred thousand, 1.7 MB, past AFL's largest input of 1 MB, which is how
//! an unbounded `elif` chain went unfound (archreview r30).
//!
//! The fuel is lower than a build's, so that one input is milliseconds and
//! AFL gets through millions of them; the bounds on text and lists are the
//! engine's own and hold at any fuel.
//!
//! Verifies: REQ-TEMPLATE-6. Technique: fuzz. Oracle: invariant.
//!
//! Checksums: none.

use atomos_jinja::{Environment, Value};

/// The stack a template is compiled and rendered on, 1 MiB: the deepest
/// nesting the parser allows needs at most 448 KiB with the engine
/// optimised, as `cargo afl` and the `replay` stage's build both optimise it
/// (`fuzz/Cargo.toml`), measured on a build VM in the tests', the release,
/// AFL's and coverage's builds (measurement 0247, 2026-12-24); more than
/// twice that is room, and an eighth of a main thread's.
const STACK: usize = 1 << 20;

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

/// One run: the escaping the first byte chooses, and the rest as a template,
/// rendered twice -- on a thread of [`STACK`] bytes, whose panic is the
/// run's.
fn exercise(data: &[u8]) {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let Ok(source) = std::str::from_utf8(rest) else {
        return;
    };
    std::thread::scope(|scope| {
        let run = std::thread::Builder::new()
            .stack_size(STACK)
            .spawn_scoped(scope, || {
                let mut environment = Environment::new();
                environment.set_fuel(100_000);
                if mode % 2 == 1 {
                    environment.set_html_escaped();
                }
                let first = render(&environment, source);
                let second = render(&environment, source);
                assert_eq!(first, second, "the template rendered differently twice");
            });
        match run.map(std::thread::ScopedJoinHandle::join) {
            Ok(Ok(())) => {}
            Ok(Err(panic)) => std::panic::resume_unwind(panic),
            Err(error) => panic!("no thread for the run: {error}"),
        }
    });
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
