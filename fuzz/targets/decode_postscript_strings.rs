// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-PDF-5, REQ-PDF-9, REQ-PDF-15.
//!
//! Every string of a PostScript program decoded, as atomos-pdf-syntax's
//! lexer reads it for the `CMap` files of fonts and the Type 4 functions of
//! the interpreter (decision 0254): literal strings with their escapes,
//! nested parentheses, octal codes and ends of line, hexadecimal strings
//! and ASCII base-85 strings, those of every procedure among them, each by
//! a lexer of the procedure's own, under a budget of bytes the input's
//! first byte sets. Every string decoded is held to the end of the run, so
//! that a small budget runs out. The lexing and the decoding end, never in
//! a panic; a string's bytes fit what was reserved for them before they
//! were decoded, at most four bytes for each byte read for the string; a
//! string the budget refuses draws nothing; what the strings held
//! reserved is all the budget has drawn; and every byte comes back once
//! they are dropped.
//!
//! Dictionary: `fuzz/dict/postscript.dict`, PostScript's delimiters and the
//! operators of CMaps and Type 4 functions, given to AFL with `-x`.
//!
//! Checksums: none.

use atomos_budget::{Budget, Limits, Resource, Stored};
use atomos_pdf_syntax::postscript::{Lexer, Token};

/// The most bytes a string decodes to for each byte it is written in: an
/// ASCII base-85 `z`, one byte, decodes to four.
const MOST_BYTES_A_BYTE: u64 = 4;

/// The share of the program's length the first byte's unit is: from 128
/// on, the budget has room for every string at once.
const SHARES: u64 = 32;

/// The strings decoded so far, each holding its bytes of the budget.
type Decoded = Vec<Stored<Vec<u8>>>;

/// A length as the budget counts it.
fn counted(length: usize) -> u64 {
    u64::try_from(length).unwrap_or(u64::MAX)
}

/// Decodes every string `lexer` reads into `decoded`, of `budget`, and a
/// procedure's by a lexer of its own.
fn exhaust(mut lexer: Lexer<'_>, budget: &Budget, decoded: &mut Decoded) {
    loop {
        let before = lexer.offset();
        match lexer.read() {
            Ok(Some(Token::String(string))) => {
                let read = counted(lexer.offset().saturating_sub(before));
                let drawn = budget.drawn(Resource::Bytes);
                match string.decode(budget) {
                    Ok(held) => {
                        assert!(
                            counted(held.len()) <= held.bytes(),
                            "a string's bytes were reserved before they were decoded"
                        );
                        assert!(
                            held.bytes() <= read.saturating_mul(MOST_BYTES_A_BYTE),
                            "at most four bytes for each byte read"
                        );
                        assert_eq!(
                            budget.drawn(Resource::Bytes),
                            drawn.saturating_add(held.bytes()),
                            "a string draws what it reserved"
                        );
                        decoded.push(held);
                    }
                    Err(refusal) => {
                        assert!(refusal.asked > refusal.available, "refused past the budget");
                        assert_eq!(
                            budget.drawn(Resource::Bytes),
                            drawn,
                            "a string refused draws nothing"
                        );
                    }
                }
            }
            Ok(Some(Token::Procedure(procedure))) => {
                exhaust(procedure.tokens(budget), budget, decoded);
            }
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => return,
        }
    }
}

/// One run: the first byte as the budget's bytes, in thirty-seconds of
/// the rest's length, the rest as a program.
fn exercise(data: &[u8]) {
    let Some((share, program)) = data.split_first() else {
        return;
    };
    let budget = Budget::new(Limits {
        bytes: counted(program.len()).saturating_mul(u64::from(*share)) / SHARES,
        work: u64::MAX,
    });
    let mut decoded = Decoded::new();
    exhaust(Lexer::new(program, &budget), &budget, &mut decoded);
    let length: usize = decoded.iter().map(|held| held.len()).sum();
    assert!(
        counted(length) <= counted(program.len()).saturating_mul(MOST_BYTES_A_BYTE),
        "the strings decode to at most four bytes for each byte of the program"
    );
    let reserved: u64 = decoded.iter().map(|held| held.bytes()).sum();
    assert_eq!(
        budget.drawn(Resource::Bytes),
        reserved,
        "the strings held are all the budget has drawn"
    );
    drop(decoded);
    assert_eq!(budget.drawn(Resource::Bytes), 0, "every byte given back");
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
