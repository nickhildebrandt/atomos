// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-PDF-37, REQ-PDF-35.
//!
//! A `CMap` program as atomos-pdf-font reads it (decision 0254): an
//! embedded encoding or a `ToUnicode` map, its codespace, CID, `.notdef`
//! and `bf` sections and a `usecmap` naming a predefined `CMap`. The input
//! is the program; its last eight bytes are also cut into character codes
//! by the `CMap` read, on a bounded budget. The reading ends in a `CMap`
//! or a refusal, the budget's stop among them, never a panic; every code
//! is read from one to four of the bytes it was given, as their big-endian
//! value, and the bytes are cut into codes to their end; every lookup of a
//! code is total.
//!
//! Checksums: none.

use atomos_budget::{Budget, Limits};
use atomos_pdf_font::cmap::CMap;

/// The budget a program is read on: room for any input the fuzzer gives
/// and its mappings, and work enough to lex it, so that a stop is the
/// budget's own refusal, read as one.
const LIMITS: Limits = Limits {
    bytes: 1 << 26,
    work: 1 << 24,
};

/// One run: the bytes as a program, its tail as a string of codes.
fn exercise(data: &[u8]) {
    let Ok(cmap) = CMap::read(data, &Budget::new(LIMITS)) else {
        return;
    };
    let mut string = data.get(data.len().saturating_sub(8)..).unwrap_or_default();
    while let Some((code, length)) = cmap.read_code(string) {
        let length = usize::from(length);
        assert!(
            (1..=4.min(string.len())).contains(&length),
            "a code is one to four of the bytes there are"
        );
        let value = string[..length]
            .iter()
            .fold(0_u32, |value, byte| (value << 8) | u32::from(*byte));
        assert_eq!(code, value, "a code is the value of its bytes");
        let _ = cmap.lookup_bf_string(code);
        let _ = cmap.lookup_cid_code(code, u8::try_from(length).unwrap_or(0));
        string = &string[length..];
    }
    assert!(string.is_empty(), "the string is cut into codes to its end");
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
        eprintln!("read_cmap: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
