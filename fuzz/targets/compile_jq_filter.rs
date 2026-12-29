// SPDX-License-Identifier: Apache-2.0

//! Any bytes as `jq` reads a filter (roadmap M24.46; §7: every parser
//! boundary): the text, where the bytes are UTF-8, lexed, parsed and
//! compiled with every definition and native filter of the command, never
//! run. Whatever the text holds, the reading ends in a filter or in a
//! refusal said as `jq` says it, never in a panic, and nesting past the
//! reader's bound (`MOST_DEPTH`, 128) is refused rather than overflowing
//! the stack (C-DEPTH-1); the same text is judged alike every time.
//!
//! Checksums: none.

/// One run: the text read and compiled, twice.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let compiles = atomos_jq::compiles(text);
    assert_eq!(
        atomos_jq::compiles(text),
        compiles,
        "a filter is judged alike every time"
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
