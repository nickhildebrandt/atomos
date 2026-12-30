// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/eval.rs`; a piped output's buffer made
//! by one function, its names by atomos's rules and its tests added.
//!
//! The `eval` builtin: runs its arguments, joined by spaces, as a script
//! in the current scope (`doc_src/cmds/eval.rst`).

use std::os::fd::RawFd;
use std::sync::Arc;

use atomos_aosh_wcstringutil::join_strings;
use libc::{STDERR_FILENO, STDOUT_FILENO};

use super::prelude::*;
use crate::io::{IoBufferfill, IoChain};
use crate::parser::BlockType;

/// Runs `eval`: its arguments joined by spaces, as a script.
///
/// # Errors
///
/// The status of the script's last command where it is not 0, and 1 where
/// no pipe could be made for an output that is piped.
pub fn eval(parser: &mut Parser, streams: &mut IoStreams, args: &mut [&wstr]) -> BuiltinResult {
    if args.len() <= 1 {
        return Ok(SUCCESS);
    }

    let new_cmd = join_strings(&args[1..], ' ');

    // Copy the full io chain; we may append bufferfills.
    let mut ios = streams.io_chain.clone();

    // If stdout is piped, then its output must go to the streams, not to the io_chain in our
    // streams, because the pipe may be intended to be consumed by a process which
    // is not yet launched (fish-shell issue 6806). If stdout is NOT redirected, it must see the
    // tty (fish-shell issue 6955). So create a bufferfill for stdout if and only if stdout is
    // piped.
    // Note do not do this if stdout is merely redirected (say, to a file); we don't want to
    // buffer in that case.
    let read_limit = parser.scope().read_limit;
    let stdout_fill = filled(&mut ios, streams.out_is_piped, read_limit, STDOUT_FILENO)?;
    // Of course the same applies to stderr.
    let stderr_fill = filled(&mut ios, streams.error_is_piped, read_limit, STDERR_FILENO)?;

    let res = parser.eval_with(&new_cmd, &ios, streams.job_group.as_ref(), BlockType::Top);
    let status = if res.was_empty {
        // fish-shell issue 5692, in particular, to catch `eval ""`, `eval "begin; end;"`, etc.
        // where we have an argument but nothing is executed.
        Ok(SUCCESS)
    } else {
        BuiltinResult::from_dynamic(res.status.status_value())
    };

    // Finish the bufferfills - exhaust and close our pipes.
    // Copy the output from the bufferfill back to the streams.
    // Note it is important that we hold no other references to the bufferfills here - they need to
    // deallocate to close.
    ios.clear();
    if let Some(stdout) = stdout_fill {
        let output = IoBufferfill::finish(stdout);
        streams.out.append_narrow_buffer(&output);
    }
    if let Some(stderr) = stderr_fill {
        let error_output = IoBufferfill::finish(stderr);
        streams.error.append_narrow_buffer(&error_output);
    }

    status
}

/// The buffer that takes what the script writes to `target`, pushed onto
/// `ios`, where that output is piped; none where it is not.
fn filled(
    ios: &mut IoChain,
    piped: bool,
    read_limit: usize,
    target: RawFd,
) -> Result<Option<Arc<IoBufferfill>>, ErrorCode> {
    if !piped {
        return Ok(None);
    }
    // A pipe that cannot be made (descriptors exhausted, most likely) fails
    // the command.
    let buffer = IoBufferfill::create_opts(read_limit, target).map_err(|_| STATUS_CMD_ERROR)?;
    ios.push(buffer.clone());
    Ok(Some(buffer))
}

#[cfg(test)]
mod tests {
    use crate::builtins::tests::ran;

    /// Verifies: REQ-SHELL-19. Technique: partition. Oracle: specification.
    #[test]
    fn eval_runs_its_arguments_joined_by_spaces_in_the_current_scope() {
        let outcome = ran("eval set -l g2_previously_undefined foo; echo $g2_previously_undefined");
        assert_eq!((outcome.output.as_str(), outcome.status), ("foo\n", 0));
        let outcome = ran("eval echo 'a  b' c");
        assert_eq!(outcome.output, "a b c\n");
    }

    /// Verifies: REQ-SHELL-19. Technique: partition. Oracle: specification.
    #[test]
    fn eval_gives_the_status_of_its_last_command() {
        let outcome = ran("false; eval true; echo $status; true; eval false; echo $status");
        assert_eq!(outcome.output, "0\n1\n");
    }

    /// Verifies: REQ-SHELL-19. Technique: partition. Oracle: specification.
    #[test]
    fn eval_of_nothing_succeeds_whatever_the_status_before() {
        let outcome = ran("function g2_empty; end; \
             false; eval; echo $status; false; eval ''; echo $status; \
             false; eval g2_empty; echo $status; false; eval 'begin; end;'; echo $status; \
             functions -e g2_empty");
        assert_eq!(outcome.output, "0\n0\n0\n0\n");
    }

    /// Verifies: REQ-SHELL-19. Technique: partition. Oracle: specification.
    #[test]
    fn eval_with_a_syntax_error_fails_with_status_123() {
        let outcome = ran("eval '('; echo $status");
        assert_eq!(outcome.output, "123\n");
    }

    /// Verifies: REQ-SHELL-19. Technique: partition. Oracle: specification.
    #[test]
    fn eval_hands_piped_output_and_errors_on_through_the_pipe() {
        let outcome = ran("eval echo out | string upper; eval 'echo error >&2' 2>| string upper");
        assert_eq!(
            (outcome.output.as_str(), outcome.errors.as_str()),
            ("OUT\nERROR\n", "")
        );
    }
}
