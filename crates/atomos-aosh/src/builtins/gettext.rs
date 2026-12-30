// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/gettext.rs`; the message catalogue's
//! look-up cut; English only.
//!
//! The `_` builtin: gives its arguments back unchanged, since the Shell's
//! messages are English and nothing is translated (`doc_src/cmds/_.rst`).

use super::prelude::*;

/// Runs `_`: writes its arguments unchanged, joined by nothing, with no
/// newline after them.
///
/// # Errors
///
/// None: `_` always succeeds.
pub fn gettext(_parser: &mut Parser, streams: &mut IoStreams, argv: &mut [&wstr]) -> BuiltinResult {
    for arg in &argv[1..] {
        streams.out.append(*arg);
    }
    Ok(SUCCESS)
}

#[cfg(test)]
mod tests {
    use crate::builtins::tests::ran;

    /// Verifies: REQ-SHELL-164. Technique: partition. Oracle: specification.
    #[test]
    fn underscore_gives_its_arguments_back_unchanged_and_joined() {
        let ran = ran("echo (_ file); _ a 'b c' -h; _; echo");
        assert_eq!((ran.output.as_str(), ran.status), ("file\nab c-h\n", 0));
    }
}
