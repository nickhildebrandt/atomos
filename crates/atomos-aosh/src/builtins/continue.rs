// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/continue.rs`; its items documented and
//! its tests added.
//!
//! The `continue` builtin: skips the rest of the innermost loop's
//! iteration (`doc_src/cmds/continue.rst`). Its work is shared with
//! `break`, in `builtin_break_continue`.

use super::prelude::*;

/// Runs `continue`: marks the innermost loop to go on with its next
/// iteration after this command.
///
/// # Errors
///
/// The status 2 for an argument, and 1 outside of a loop.
pub fn r#continue(
    parser: &mut Parser,
    streams: &mut IoStreams,
    argv: &mut [&wstr],
) -> BuiltinResult {
    builtin_break_continue(parser, streams, argv)
}

#[cfg(test)]
mod tests {
    use crate::builtins::tests::ran;

    /// Verifies: REQ-SHELL-337. Technique: partition. Oracle: specification.
    #[test]
    fn continue_skips_the_rest_of_the_iteration_only() {
        let outcome = ran("for i in 1 2 3; test $i = 2; and continue; echo $i; end; echo done");
        assert_eq!(
            (outcome.output.as_str(), outcome.status),
            ("1\n3\ndone\n", 0)
        );
    }

    /// Verifies: REQ-SHELL-14. Technique: partition. Oracle: specification.
    #[test]
    fn continue_outside_a_loop_is_refused() {
        let outcome = ran("eval continue");
        assert_eq!(
            (
                outcome.output.as_str(),
                outcome.errors.as_str(),
                outcome.status
            ),
            ("", "continue: Not inside of loop\n", 1)
        );
    }
}
