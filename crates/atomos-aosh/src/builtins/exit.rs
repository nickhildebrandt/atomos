// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/exit.rs`; its names by atomos's rules,
//! its items documented and its tests added.
//!
//! The `exit` builtin: ends the Shell, or the file being sourced
//! (`doc_src/cmds/exit.rst`). Its argument is read as `return` reads its
//! own.

use std::ops::ControlFlow;

use super::prelude::*;
use super::r#return::parse_return_value;

/// Runs `exit`: marks the current script to end, with the given status or
/// the last command's.
///
/// # Errors
///
/// The status 2 for more than one argument or one that is no integer, and
/// otherwise the status the Shell is to end with, where it is not 0.
pub fn exit(parser: &mut Parser, streams: &mut IoStreams, args: &mut [&wstr]) -> BuiltinResult {
    let status = match parse_return_value(args, parser, streams) {
        ControlFlow::Continue(status) => status,
        ControlFlow::Break(result) => return result,
    };

    // Mark that we are exiting in the parser.
    // TODO: in concurrent mode this won't successfully exit a pipeline, as there are other parsers
    // involved. That is, `exit | sleep 1000` may not exit as hoped. Need to rationalize what
    // behavior we want here.
    parser.libdata_mut().exit_current_script = true;

    BuiltinResult::from_dynamic(status)
}

#[cfg(test)]
mod tests {
    use crate::builtins::tests::ran;

    /// Verifies: REQ-SHELL-15. Technique: partition. Oracle: specification.
    #[test]
    fn exit_ends_the_script_with_the_code_it_is_given() {
        let outcome = ran("echo before; exit 5; echo after");
        assert_eq!((outcome.output.as_str(), outcome.status), ("before\n", 5));
    }

    /// Verifies: REQ-SHELL-15. Technique: partition. Oracle: specification.
    #[test]
    fn exit_without_a_code_ends_with_the_last_command_s_status() {
        let outcome = ran("false; exit; echo after");
        assert_eq!((outcome.output.as_str(), outcome.status), ("", 1));
        let outcome = ran("true; exit");
        assert_eq!(outcome.status, 0);
    }

    /// Verifies: REQ-SHELL-17. Technique: partition. Oracle: specification.
    #[test]
    fn exit_with_a_word_that_is_no_integer_is_refused_and_does_not_end() {
        let outcome = ran("exit abc; echo $status");
        assert_eq!(outcome.output, "2\n");
        assert!(
            outcome.errors.starts_with("exit: abc: invalid integer\n"),
            "{}",
            outcome.errors
        );
    }
}
