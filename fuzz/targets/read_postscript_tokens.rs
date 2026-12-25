// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-PDF-9, REQ-PDF-15.
//!
//! A PostScript program as atomos-pdf-syntax's lexer reads it for the
//! `CMap` files of fonts and the Type 4 functions of the interpreter
//! (decision 0254): every token of the input, each procedure's tokens
//! again. The lexing ends in its end or an error, never a panic; every
//! token moves the offset strictly forward, so there are at most as many
//! tokens as bytes; an error ends the lexing; and a procedure, lexed whole
//! when it was read, lexes again without error.
//!
//! Checksums: none.

use atomos_pdf_syntax::postscript::{Lexer, Token};

/// Lexes all of `lexer`, a procedure's tokens again; the tokens read.
fn exhaust(mut lexer: Lexer<'_>, inside_procedure: bool) -> usize {
    let mut count = 0_usize;
    loop {
        let before = lexer.offset();
        match lexer.read() {
            Ok(Some(token)) => {
                assert!(lexer.offset() > before, "a token moves the offset forward");
                if let Token::Procedure(procedure) = token {
                    exhaust(procedure.tokens(), true);
                }
                count += 1;
            }
            Ok(None) => return count,
            Err(_) => {
                assert!(!inside_procedure, "a procedure's tokens lex without error");
                assert_eq!(lexer.read(), Ok(None), "an error ends the lexing");
                return count;
            }
        }
    }
}

/// One run: the bytes as a program.
fn exercise(data: &[u8]) {
    let count = exhaust(Lexer::new(data), false);
    assert!(count <= data.len(), "at most a token a byte");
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
        eprintln!("read_postscript_tokens: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
