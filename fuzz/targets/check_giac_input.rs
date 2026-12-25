// SPDX-License-Identifier: GPL-3.0-or-later

//! A text as `atomos_giac::Input` takes it (decision 0204): the one boundary
//! between safe code and Giac's language, which reads files, memory and the
//! process and assigns where it is not held to a small grammar (§7: every
//! parser boundary). What is checked, held to a reading of the grammar of
//! its own here, and nothing more:
//!
//! - every text is an input or refused, never with a panic, and a refusal
//!   at a byte names a byte of the text;
//! - an input holds its text's bytes, and only the grammar's characters;
//! - its brackets match, no deeper than `DEEPEST_INPUT`;
//! - every name in it is a symbol `v0`, `v1`, ... or one of `WORDS`;
//! - every `=` stands directly in the brackets that opened the arguments
//!   of one of `EQUATION_WORDS`, one in an argument at most.
//!
//! Checksums: none.

use atomos_giac::{DEEPEST_INPUT, EQUATION_WORDS, Input, Refusal, WORDS};

/// One run: the text taken or refused, and an input held to the grammar.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let input = match Input::new(text) {
        Ok(input) => input,
        Err(
            Refusal::ZeroByte { position }
            | Refusal::Character { position, .. }
            | Refusal::Assignment { position }
            | Refusal::Bracket { position }
            | Refusal::Nesting { position },
        ) => {
            assert!(position < text.len(), "{position} beyond {text:?}");
            return;
        }
        Err(Refusal::Name { name }) => {
            assert!(
                text.contains(&name) && !WORDS.contains(&name.as_str()),
                "{name}"
            );
            return;
        }
        Err(Refusal::TooLong { .. }) => return,
    };
    assert_eq!(input.text(), text);
    held_to_the_grammar(text);
}

/// Reads an input again, token by token, and holds it to the grammar.
fn held_to_the_grammar(text: &str) {
    // The open brackets, each whether a word of an equation opened it and
    // whether its argument read has an `=`.
    let mut open: Vec<(bool, bool)> = Vec::new();
    let mut name = String::new();
    let mut last_name = String::new();
    for character in text.chars().chain(std::iter::once(' ')) {
        if character.is_ascii_alphanumeric() || character == '_' {
            if !name.is_empty() || character.is_ascii_alphabetic() {
                name.push(character);
                continue;
            }
        } else if !name.is_empty() {
            assert!(
                symbol(&name) || WORDS.contains(&name.as_str()),
                "{name} in {text:?}"
            );
            last_name = std::mem::take(&mut name);
        }
        match character {
            '(' => {
                open.push((EQUATION_WORDS.contains(&last_name.as_str()), false));
                assert!(open.len() <= DEEPEST_INPUT, "{text:?} nests deeper");
            }
            ')' => assert!(open.pop().is_some(), "{text:?} closes what it never opened"),
            '=' => {
                assert!(open.last() == Some(&(true, false)), "{text:?} assigns");
                open.last_mut()
                    .into_iter()
                    .for_each(|bracket| bracket.1 = true);
            }
            ',' => open
                .last_mut()
                .into_iter()
                .for_each(|bracket| bracket.1 = false),
            ' ' => {}
            other => assert!(
                other.is_ascii_digit() || "+-*/^!.".contains(other),
                "{other:?} in {text:?}"
            ),
        }
        if !character.is_ascii_alphanumeric() {
            last_name.clear();
        }
    }
    assert!(open.is_empty(), "{text:?} leaves a bracket open");
}

/// Whether a name is a symbol: `v` and a number without a leading nought.
fn symbol(name: &str) -> bool {
    name.strip_prefix('v').is_some_and(|digits| {
        !digits.is_empty()
            && digits.bytes().all(|byte| byte.is_ascii_digit())
            && (digits == "0" || !digits.starts_with('0'))
    })
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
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
        eprintln!("check_giac_input: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
