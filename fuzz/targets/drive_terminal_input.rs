// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-CLI-284, REQ-CLI-286, REQ-CLI-287, REQ-CLI-288. Technique:
//! property. Oracle: invariant.
//!
//! A terminal's input as `atomos-terminal-input` reads it (roadmap
//! M3.364): any bytes, from
//! the first, read whole by one decoder and in pieces by another, never a
//! panic -- both give the same events, so that where a read cut the stream
//! decides nothing; a paste is at most the bound it was read under and one
//! refused is longer; and nothing unrecognised is kept past its bound.
//!
//! The first byte says what the program did before the input came, a bit
//! for each query asked -- the background, the cursor's place, kitty's
//! flags, DA1 -- and its fifth bit whether it set bracketed paste;
//! the second byte the paste's bound, 0 to 255; the third byte's low four
//! bits the length of every piece the second decoder reads, 1 to 16. The
//! rest is the terminal's input. Its seeds are each recorded peer's bytes
//! (`crates/atomos-terminal-input/tests/golden/recorded/`), every row's
//! reads one after another behind a header that asks the round's queries,
//! and the query round's replies, a paste and a lone Escape.
//!
//! The input comes from the terminal and every program between it and
//! atomos: an ssh hop, a multiplexer, a serial line, a program `cat` lets
//! write to the terminal that answers.
//!
//! Checksums: none.

use atomos_terminal_input::{Decoder, Event, Paste, Query, SEQUENCE_LIMIT, STRING_LIMIT};
use atomos_terminal_text::Piece;

/// A decoder that was asked what `asked`'s bits say, its program having
/// set bracketed paste where the fifth says so, taking pastes of at most
/// `limit` bytes.
fn asking(asked: u8, limit: usize) -> Decoder {
    let mut decoder = Decoder::new(limit);
    for (bit, query) in [
        Query::Background,
        Query::CursorPosition,
        Query::KeyboardFlags,
        Query::PrimaryAttributes,
    ]
    .into_iter()
    .enumerate()
    {
        if asked & (1 << bit) != 0 {
            decoder.asked(query);
        }
    }
    decoder.bracketed_paste(asked & (1 << 4) != 0, &mut Vec::new());
    decoder
}

/// How many bytes `paste` holds, counted over its text's pieces.
fn pasted(paste: &Paste) -> usize {
    paste
        .text()
        .pieces()
        .map(|piece| match piece {
            Piece::Text(text) => text.len(),
            Piece::Control(character, _) => character.len_utf8(),
            Piece::Malformed(_) => 1,
        })
        .sum()
}

/// One run: the input read whole and in pieces.
fn exercise(data: &[u8]) {
    let [asked, limit, piece, input @ ..] = data else {
        return;
    };
    let limit = usize::from(*limit);
    let mut whole = asking(*asked, limit);
    let mut expected = Vec::new();
    whole.decode(input, &mut expected);
    whole.expire(&mut expected);
    let mut pieces = asking(*asked, limit);
    let mut events = Vec::new();
    for chunk in input.chunks(usize::from(piece & 15) + 1) {
        pieces.decode(chunk, &mut events);
    }
    pieces.expire(&mut events);
    assert_eq!(events, expected);
    for event in &events {
        match event {
            Event::Paste(paste) => assert!(pasted(paste) <= limit),
            Event::PasteRefused { length } => assert!(*length > limit),
            // A string, kept with its introducer in 7 bits or in 8, raw or
            // in UTF-8, to its own bound; a control sequence and anything
            // else to a sequence's.
            Event::Unrecognised(bytes) => match bytes.as_slice() {
                [0x1b, b']' | b'P' | b'_' | b'X' | b'^', ..]
                | [0x90 | 0x98 | 0x9d | 0x9e | 0x9f, ..]
                | [0xc2, 0x90 | 0x98 | 0x9d | 0x9e | 0x9f, ..] => {
                    assert!(bytes.len() <= STRING_LIMIT);
                }
                _ => assert!(bytes.len() <= SEQUENCE_LIMIT),
            },
            _ => {}
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
