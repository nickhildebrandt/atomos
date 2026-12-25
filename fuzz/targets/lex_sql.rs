// SPDX-License-Identifier: Apache-2.0

//! SQL as the pooler's own lexer and classifier read it (decision 0158,
//! §7: every parser boundary), with plain strings taking backslash escapes
//! and without. Whatever the bytes are, the lexer refuses them or gives
//! tokens in order, apart and within the text; every name and string reads
//! or is refused without a crash; and the classifier's statements lie
//! within the text, in order.
//!
//! Checksums: none.

use atomos_pgwire::{classifier, lexer};

/// One run: the text lexed and classified under both string settings.
fn exercise(data: &[u8]) {
    for standard in [true, false] {
        if let Ok(tokens) = lexer::lex(data, standard) {
            let mut end = 0;
            for token in &tokens {
                assert!(end <= token.start && token.start < token.end && token.end <= data.len());
                end = token.end;
                let _ = lexer::name(data, token);
                let _ = lexer::string(data, token, standard);
            }
        }
        if let Ok(statements) = classifier::classify(data, standard) {
            let mut end = 0;
            for statement in &statements {
                assert!(end <= statement.start && statement.start <= statement.end);
                assert!(statement.end <= data.len());
                end = statement.end;
            }
        }
    }
    let _ = classifier::effects_of(data);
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
        eprintln!("lex_sql: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
