// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/breakpoint.rs`; the breakpoint's block
//! split into `debugged` for its tests, its names by atomos's rules and its
//! tests added; a sole `--help` its page.
//!
//! The `breakpoint` builtin: stops a script and reads commands from the
//! terminal until the person ends the debugger (`doc_src/cmds/breakpoint.rst`).

use libc::STDIN_FILENO;

use super::prelude::*;
use crate::builtins::Error;
use crate::io::IoChain;
use crate::parser::{Block, BlockType};
use crate::reader::reader_read;
use crate::{error_format, error_text};

/// Runs `breakpoint`: in an interactive Shell, reads and runs commands
/// from the terminal in the breakpoint's scope until the person ends it; a
/// sole `--help` prints its page (REQ-SHELL-477).
///
/// # Errors
///
/// The status 2 for an argument, 1 in a Shell that is not interactive, 123
/// at an interactive prompt, and otherwise the last status of the
/// debugger's commands, where it is not 0.
pub fn breakpoint(
    parser: &mut Parser,
    streams: &mut IoStreams,
    argv: &mut [&wstr],
) -> BuiltinResult {
    let cmd = argv[0];
    if asks_for_page(&argv[1..]) {
        builtin_print_help(parser, streams, cmd);
        return Ok(SUCCESS);
    }
    if argv.len() != 1 {
        error_format!(Error::UNEXP_ARG_COUNT, 0, argv.len() - 1)
            .cmd(cmd)
            .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    }

    // If we're not interactive then we can't enter the debugger. So treat this command as a no-op.
    if !parser.is_interactive() {
        return Err(STATUS_CMD_ERROR);
    }

    // Ensure we don't allow creating a breakpoint at an interactive prompt. There may be a simpler
    // or clearer way to do this but this works.
    if parser
        .block_at_index(1)
        .is_none_or(|block| block.typ() == BlockType::Breakpoint)
    {
        error_text!("Command not valid at an interactive prompt")
            .cmd(cmd)
            .finish(streams);
        return Err(STATUS_ILLEGAL_CMD);
    }

    // The one call that needs a terminal at the Shell's standard input.
    debugged(parser, streams.io_chain, |parser, io| {
        reader_read(parser, STDIN_FILENO, io)
    })
}

/// Runs `debugger`, which reads and runs the person's commands, in the
/// breakpoint's own block.
///
/// # Errors
///
/// The debugger's own failure, with its block left as fish leaves it, and
/// otherwise the last status of the debugger's commands, where it is not 0.
fn debugged(
    parser: &mut Parser,
    io_chain: &IoChain,
    debugger: impl FnOnce(&mut Parser, &IoChain) -> Result<(), ErrorCode>,
) -> BuiltinResult {
    let breakpoint_block = parser.push_block(Block::breakpoint_block());
    debugger(parser, io_chain)?;
    parser.pop_block(breakpoint_block);
    BuiltinResult::from_dynamic(parser.last_status())
}

#[cfg(test)]
mod tests {
    use super::debugged;
    use crate::builtins::tests::{Shell, ran};
    use crate::env::Statuses;
    use crate::io::IoChain;
    use crate::parser::{Block, BlockType};

    /// Verifies: REQ-SHELL-20. Technique: partition. Oracle: specification.
    #[test]
    fn breakpoint_with_an_argument_is_refused() {
        let outcome = ran("breakpoint foo");
        assert_eq!(outcome.status, 2);
        assert_eq!(outcome.errors, "breakpoint: expected 0 arguments; got 1\n");
    }

    /// Verifies: REQ-SHELL-20. Technique: partition. Oracle: specification.
    #[test]
    fn breakpoint_in_a_shell_that_is_not_interactive_does_nothing() {
        let outcome = ran("breakpoint; echo $status");
        assert_eq!(
            (outcome.output.as_str(), outcome.errors.as_str()),
            ("1\n", "")
        );
    }

    /// Verifies: REQ-SHELL-20. Technique: partition. Oracle: specification.
    #[test]
    fn breakpoint_at_an_interactive_prompt_is_refused() {
        let mut shell = Shell::new();
        let _interactive = shell
            .parser()
            .push_scope(|scope| scope.is_interactive = true);
        let outcome = shell.ran("breakpoint");
        assert_eq!(outcome.status, 123);
        assert_eq!(
            outcome.errors,
            "breakpoint: Command not valid at an interactive prompt\n"
        );
    }

    /// Verifies: REQ-SHELL-20. Technique: partition. Oracle: specification.
    #[test]
    fn breakpoint_at_a_breakpoint_s_own_prompt_is_refused() {
        let mut shell = Shell::new();
        let _interactive = shell
            .parser()
            .push_scope(|scope| scope.is_interactive = true);
        let held = shell.parser().push_block(Block::breakpoint_block());
        let outcome = shell.ran("breakpoint");
        shell.parser().pop_block(held);
        assert_eq!(outcome.status, 123);
        assert_eq!(
            outcome.errors,
            "breakpoint: Command not valid at an interactive prompt\n"
        );
    }

    /// Verifies: REQ-SHELL-342. Technique: partition. Oracle: specification.
    #[test]
    fn the_debugger_runs_in_the_breakpoint_s_block_and_its_last_status_is_answered() {
        let mut shell = Shell::new();
        let parser = shell.parser();
        let blocks = parser.blocks_size();
        for (status, answered) in [(0, Ok(0)), (5, Err(5))] {
            let outcome = debugged(parser, &IoChain::new(), |parser, _| {
                assert_eq!(
                    parser.block_at_index(0).map(Block::typ),
                    Some(BlockType::Breakpoint)
                );
                parser.set_last_statuses(Statuses::just(status));
                Ok(())
            });
            assert_eq!(outcome.map(|_| 0), answered);
            assert_eq!(parser.blocks_size(), blocks);
        }
        let held = parser.blocks_size();
        assert_eq!(
            debugged(parser, &IoChain::new(), |_, _| Err(7)).map(|_| 0),
            Err(7)
        );
        assert_eq!(parser.blocks_size(), held + 1);
        let left = parser.block_at_index(0).map(Block::typ);
        assert_eq!(left, Some(BlockType::Breakpoint));
    }
}
