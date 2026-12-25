// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-PDF-9, REQ-PDF-15.
//!
//! A PostScript program as atomos-pdf-syntax's lexer reads it for the
//! `CMap` files of fonts and the Type 4 functions of the interpreter
//! (decision 0254): every token of the input, each procedure's tokens
//! again, under a work budget the input's first byte sets. The lexing ends
//! in its end or an error, never a panic; every token moves the offset
//! strictly forward, so there are at most as many tokens as bytes; an
//! error ends the lexing; a procedure, lexed whole when it was read, lexes
//! again without error or is stopped by the budget; and every kilobyte a
//! lexer read is a unit of work spent, within the budget, so that the
//! reading never outlasts it.
//!
//! Checksums: none.

use atomos_budget::{Budget, Limits, Resource};
use atomos_pdf_syntax::postscript::{Error, Lexer, Token};

/// The bytes of a work unit, as the lexer counts them.
const BYTES_A_WORK_UNIT: usize = 1024;

/// What the lexers of one run read: the work units their bytes cost, and
/// whether the budget stopped one.
#[derive(Default)]
struct Read {
    units: usize,
    stopped: bool,
}

/// Lexes all of `lexer`, a procedure's tokens again; the tokens read.
fn exhaust(
    mut lexer: Lexer<'_>,
    budget: &Budget,
    inside_procedure: bool,
    read: &mut Read,
) -> usize {
    let mut count = 0_usize;
    let mut walked = 0_usize;
    let tally = |walked: usize, read: &mut Read| read.units += walked / BYTES_A_WORK_UNIT;
    loop {
        let before = lexer.offset();
        match lexer.read() {
            Ok(Some(token)) => {
                assert!(lexer.offset() > before, "a token moves the offset forward");
                walked += lexer.offset() - before;
                if let Token::Procedure(procedure) = token {
                    exhaust(procedure.tokens(budget), budget, true, read);
                }
                count += 1;
            }
            Ok(None) => {
                tally(walked, read);
                return count;
            }
            Err(error) => {
                if let Error::Stopped { .. } = error {
                    read.stopped = true;
                } else {
                    assert!(!inside_procedure, "a procedure's tokens lex without error");
                }
                assert_eq!(lexer.read(), Ok(None), "an error ends the lexing");
                tally(walked, read);
                return count;
            }
        }
    }
}

/// One run: the first byte as the work units of the budget, in eighths
/// of the rest's kilobytes, the rest as a program.
fn exercise(data: &[u8]) {
    let Some((share, program)) = data.split_first() else {
        return;
    };
    let work = (program.len() / BYTES_A_WORK_UNIT) * usize::from(*share) / 8;
    let budget = Budget::new(Limits {
        bytes: u64::MAX,
        work: u64::try_from(work).unwrap_or(u64::MAX),
    });
    let mut read = Read::default();
    let count = exhaust(Lexer::new(program, &budget), &budget, false, &mut read);
    assert!(count <= program.len(), "at most a token a byte");
    let spent = usize::try_from(budget.drawn(Resource::Work)).unwrap_or(usize::MAX);
    assert!(spent <= work, "the work spent is within the budget");
    if !read.stopped {
        assert!(read.units <= spent, "every kilobyte read is work spent");
    }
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
