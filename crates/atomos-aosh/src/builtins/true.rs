// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/true.rs`; its item documented and tests
//! added.
//!
//! The `true` builtin: returns a successful result (`doc_src/cmds/true.rst`).

use super::prelude::*;

/// Runs `true`: sets the status to 0, whatever its arguments.
///
/// # Errors
///
/// None: `true` always succeeds.
pub fn r#true(
    _parser: &mut Parser,
    _streams: &mut IoStreams,
    _argv: &mut [&wstr],
) -> BuiltinResult {
    Ok(SUCCESS)
}

#[cfg(test)]
mod tests {
    use crate::builtins::tests::ran;

    /// Verifies: REQ-SHELL-1. Technique: partition. Oracle: specification.
    #[test]
    fn true_and_its_alias_succeed_silently_whatever_their_arguments() {
        for script in ["true", "true --help -x word", ":", ": any thing"] {
            let ran = ran(script);
            assert_eq!(
                (ran.output.as_str(), ran.errors.as_str(), ran.status),
                ("", "", 0),
                "{script}"
            );
        }
    }
}
