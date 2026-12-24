// SPDX-License-Identifier: GPL-3.0-or-later

//! An answer of Giac's as the Calculator reads it back
//! (`atomos_calculator_model::algebra::answer`, decision 0204): the bytes a
//! process that runs Giac on what a person typed hands back, read as
//! hostile (§7: every parser boundary). What is checked, and nothing more:
//!
//! - every text is read or refused, never with a panic; a refusal at a
//!   byte names a byte of the text;
//! - what is read, written in Giac's language, reads back to an expression
//!   written the same: the writer and the reader agree on every tree the
//!   reader makes;
//! - what is read is written in the Calculator's language as a text;
//! - what is read, checked against itself as the answer to a
//!   simplification, never disagrees: the cross-check computes every tree
//!   the reader makes the same way twice.
//!
//! The first byte chooses how many symbols the request had, 0 to 8. The
//! rest is the answer.
//!
//! Checksums: none.

use atomos_calculator_model::algebra::answer::{Error, read};
use atomos_calculator_model::algebra::command::Command;
use atomos_calculator_model::algebra::printing::{Dialect, written};
use atomos_calculator_model::algebra::verification::{Verdict, verify};
use atomos_calculator_model::budget::STACK_BYTES;
use atomos_calculator_model::number::AngleUnit;

/// The names the symbols are written with in the Calculator's language.
const NAMES: [&str; 8] = ["x", "y", "z", "a", "b", "c", "t", "s"];

/// The answer read, written in both languages, read back and checked
/// against itself.
fn exercise(data: &[u8]) {
    let [selector, rest @ ..] = data else {
        return;
    };
    let Ok(answer) = std::str::from_utf8(rest) else {
        return;
    };
    let symbols = usize::from(*selector) % (NAMES.len() + 1);
    let expression = match read(answer, symbols) {
        Ok(expression) => expression,
        Err(Error::Grammar { position }) => {
            assert!(
                position <= answer.len(),
                "{position} beyond {}",
                answer.len()
            );
            return;
        }
        Err(_) => return,
    };
    let giac = written(&expression, Dialect::Giac);
    let again = read(&giac, symbols).unwrap_or_else(|error| panic!("{giac}: {error}"));
    assert_eq!(written(&again, Dialect::Giac), giac, "{answer}");
    let names: Vec<String> = NAMES[..symbols]
        .iter()
        .map(|name| (*name).to_owned())
        .collect();
    assert!(!written(&expression, Dialect::Calculator(&names)).is_empty());
    let itself = Command::Simplify {
        expression: expression.clone(),
    };
    let verdict = verify(&itself, &expression, symbols, AngleUnit::Radians);
    assert!(
        !matches!(verdict, Verdict::Disagrees { .. }),
        "{answer} disagrees with itself"
    );
}

/// Each input on the stack the calculator evaluates on, its program's
/// 16 MiB (`budget::STACK_BYTES`): the reading of Giac's answers, whose
/// bound (`DEEPEST`, 2,048) needs more than the fixed stack (measurement
/// 0249), runs on no more than in the program.
#[expect(
    clippy::disallowed_methods,
    reason = "the calculator's readers run on the stack its program declares for them (C-FUZZ-1, ci/owners.tsv)"
)]
fn main() {
    atomos_fuzz::run_on(STACK_BYTES, exercise);
}
