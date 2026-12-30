// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/break.rs`; its items documented and its
//! tests added.
//!
//! The `break` builtin: stops the innermost loop (`doc_src/cmds/break.rst`).
//! Its work is shared with `continue`, in `builtin_break_continue`.

use super::prelude::*;

/// Runs `break`: marks the innermost loop to end after this command.
///
/// # Errors
///
/// The status 2 for an argument, and 1 outside of a loop.
pub fn r#break(parser: &mut Parser, streams: &mut IoStreams, argv: &mut [&wstr]) -> BuiltinResult {
    builtin_break_continue(parser, streams, argv)
}

#[cfg(test)]
mod tests {
    use crate::builtins::tests::ran;

    /// Verifies: REQ-SHELL-13. Technique: partition. Oracle: specification.
    #[test]
    fn break_ends_the_innermost_loop_and_the_outer_goes_on() {
        let outcome =
            ran("for i in 1 2; for j in a b c; test $j = b; and break; echo $i$j; end; end");
        assert_eq!((outcome.output.as_str(), outcome.status), ("1a\n2a\n", 0));
    }

    /// Verifies: REQ-SHELL-14. Technique: partition. Oracle: specification.
    #[test]
    fn break_outside_a_loop_is_refused() {
        let outcome = ran("eval break");
        assert_eq!(
            (
                outcome.output.as_str(),
                outcome.errors.as_str(),
                outcome.status
            ),
            ("", "break: Not inside of loop\n", 1)
        );
    }

    /// Verifies: REQ-SHELL-14. Technique: partition. Oracle: specification.
    #[test]
    fn break_inside_a_function_called_from_a_loop_is_refused() {
        let outcome = ran("function g2_break_in_function; eval break; end; \
             for i in 1; g2_break_in_function; echo $status; end; \
             functions -e g2_break_in_function");
        assert_eq!(outcome.output, "1\n");
        assert_eq!(outcome.errors, "break: Not inside of loop\n");
    }

    /// Verifies: REQ-SHELL-14. Technique: partition. Oracle: specification.
    #[test]
    fn break_with_an_argument_is_refused() {
        let outcome = ran("for i in 1; eval break 2; echo $status; end");
        assert_eq!(outcome.output, "2\n");
        assert!(
            outcome.errors.starts_with("break: 2: unknown option"),
            "{}",
            outcome.errors
        );
    }
}
