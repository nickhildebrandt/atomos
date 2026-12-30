// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/false.rs`; its items documented and its
//! test added.
//!
//! The `false` builtin: returns an unsuccessful result (`doc_src/cmds/false.rst`).

use super::prelude::*;

/// Runs `false`: sets the status to 1, whatever its arguments.
///
/// # Errors
///
/// Always: status 1, `false`'s whole answer.
pub fn r#false(
    _parser: &mut Parser,
    _streams: &mut IoStreams,
    _argv: &mut [&wstr],
) -> BuiltinResult {
    Err(STATUS_CMD_ERROR)
}

#[cfg(test)]
mod tests {
    use crate::builtins::tests::ran;

    /// Verifies: REQ-SHELL-1. Technique: partition. Oracle: specification.
    #[test]
    fn false_fails_silently_with_status_one_whatever_its_arguments() {
        for script in ["false", "false --help -x word"] {
            let ran = ran(script);
            assert_eq!(
                (ran.output.as_str(), ran.errors.as_str(), ran.status),
                ("", "", 1),
                "{script}"
            );
        }
    }
}
