// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/block.rs`; the held block found without
//! `unwrap` or `panic!`, its names by atomos's rules and its test added.
//!
//! The `block` builtin: holds back the delivery of events until the block
//! is released (`doc_src/cmds/block.rst`).

use super::prelude::*;
use crate::error_text;
use crate::parser::Block;

/// Where a block holds: until the innermost function's scope ends (unset),
/// until `block -e` (global), or until the innermost block's scope ends
/// (local).
#[derive(Debug, Clone, Copy, PartialEq, Default)]
enum Scope {
    #[default]
    Unset,
    Global,
    Local,
}

/// The options of `block`.
#[derive(Debug, Clone, Copy, Default)]
struct Options {
    scope: Scope,
    erase: bool,
    print_help: bool,
}

/// The short options of `block`.
const SHORT_OPTS: &wstr = L!("eghl");
/// The long options of `block`.
const LONG_OPTS: &[WOption] = &[
    wopt(L!("erase"), ArgType::NoArgument, 'e'),
    wopt(L!("local"), ArgType::NoArgument, 'l'),
    wopt(L!("global"), ArgType::NoArgument, 'g'),
    wopt(L!("help"), ArgType::NoArgument, 'h'),
];

/// Reads the options of `block`.
fn parse_options(
    args: &mut [&wstr],
    parser: &Parser,
    streams: &mut IoStreams,
) -> Result<Options, ErrorCode> {
    let cmd = args[0];
    let mut opts = Options::default();
    let mut w = WGetopter::new(SHORT_OPTS, LONG_OPTS, args);
    while let Some(c) = w.next_opt() {
        match c {
            'h' => opts.print_help = true,
            'g' => opts.scope = Scope::Global,
            'l' => opts.scope = Scope::Local,
            'e' => opts.erase = true,
            ';' => {
                builtin_unexpected_argument(parser, streams, cmd, args[w.wopt_index - 1], false);
                return Err(STATUS_INVALID_ARGS);
            }
            // An unknown option; no option of `block` takes an argument, so no
            // other answer is given.
            _ => {
                builtin_unknown_option(parser, streams, cmd, args[w.wopt_index - 1], false);
                return Err(STATUS_INVALID_ARGS);
            }
        }
    }
    Ok(opts)
}

/// Runs `block`: holds back the delivery of events, or with `-e` releases
/// the global block.
///
/// # Errors
///
/// The status 2 for an unknown option or a scope given with `-e`, and 1
/// for `-e` where no global block is held.
pub fn block(parser: &mut Parser, streams: &mut IoStreams, args: &mut [&wstr]) -> BuiltinResult {
    let cmd = args[0];
    let opts = parse_options(args, parser, streams)?;

    if opts.print_help {
        builtin_print_help(parser, streams, cmd);
        return Ok(SUCCESS);
    }

    if opts.erase {
        if opts.scope != Scope::Unset {
            error_text!("Can not specify scope when removing block")
                .cmd(cmd)
                .finish(streams);
            return Err(STATUS_INVALID_ARGS);
        }

        if parser.global_event_blocks == 0 {
            error_text!("No blocks defined").cmd(cmd).finish(streams);
            return Err(STATUS_CMD_ERROR);
        }
        parser.global_event_blocks -= 1;
        return Ok(SUCCESS);
    }

    match held_block(parser, opts.scope) {
        Some(block) => block.event_blocks = true,
        None => parser.global_event_blocks += 1,
    }

    Ok(SUCCESS)
}

/// The block that is to hold the events, or none where the block is
/// global: for `-l` the innermost block, unless it is the outermost;
/// without a scope the innermost block that is no function call, which is
/// the function's own scope.
fn held_block(parser: &mut Parser, scope: Scope) -> Option<&mut Block> {
    let index = match scope {
        // If this is the outermost block, then we're global.
        Scope::Local => (parser.blocks_size() > 1).then_some(0),
        Scope::Global => None,
        Scope::Unset => (0..parser.blocks_size()).find(|&index| {
            parser
                .block_at_index(index)
                .is_some_and(|block| !block.is_function_call())
        }),
    }?;
    parser.block_at_index_mut(index)
}

#[cfg(test)]
mod tests {
    use crate::builtins::tests::ran;

    /// Verifies: REQ-SHELL-21. Technique: partition. Oracle: specification.
    #[test]
    fn a_global_block_holds_events_until_it_is_erased() {
        let outcome = ran(
            "function g2_block_foo --on-event g2_block_foo; set -g g2_log_global $g2_log_global fired; end; \
             block -g; emit g2_block_foo; set -g g2_log_global $g2_log_global emitted; block -e; \
             set -g g2_log_global $g2_log_global released; emit g2_block_foo; echo $g2_log_global; \
             functions -e g2_block_foo; set -e g2_log_global",
        );
        assert_eq!(outcome.output, "emitted fired released fired\n");
    }

    /// Verifies: REQ-SHELL-338. Technique: partition. Oracle: specification.
    #[test]
    fn a_block_without_scope_holds_until_its_function_ends() {
        let outcome = ran(
            "function g2_block_bar --on-event g2_block_bar; set -g g2_log_function $g2_log_function fired; end; \
             function g2_blocking; block; emit g2_block_bar; set -g g2_log_function $g2_log_function in-function; end; \
             g2_blocking; set -g g2_log_function $g2_log_function after; echo $g2_log_function; \
             functions -e g2_block_bar g2_blocking; set -e g2_log_function",
        );
        assert_eq!(outcome.output, "in-function fired after\n");
    }

    /// Verifies: REQ-SHELL-339. Technique: partition. Oracle: specification.
    #[test]
    fn a_local_block_holds_until_its_innermost_block_ends() {
        let outcome = ran(
            "function g2_block_baz --on-event g2_block_baz; set -g g2_log_local $g2_log_local fired; end; \
             begin; block -l; emit g2_block_baz; set -g g2_log_local $g2_log_local in-begin; end; \
             set -g g2_log_local $g2_log_local after; echo $g2_log_local; \
             functions -e g2_block_baz; set -e g2_log_local",
        );
        // The block is released at the end of the begin block; what it held is
        // delivered when events are next delivered, after the next command.
        assert_eq!(outcome.output, "in-begin after fired\n");
    }

    /// Verifies: REQ-SHELL-340. Technique: boundary. Oracle: specification.
    #[test]
    fn a_local_block_at_the_outermost_scope_is_global() {
        let outcome = ran(
            "function g2_block_qux --on-event g2_block_qux; set -g g2_log_outermost $g2_log_outermost fired; end; \
             block -l; emit g2_block_qux; set -g g2_log_outermost $g2_log_outermost held; block -e; \
             set -g g2_log_outermost $g2_log_outermost released; echo $g2_log_outermost; \
             functions -e g2_block_qux; set -e g2_log_outermost",
        );
        assert_eq!(outcome.output, "held fired released\n");
    }

    /// Verifies: REQ-SHELL-22. Technique: partition. Oracle: specification.
    #[test]
    fn erasing_with_a_scope_or_without_a_global_block_is_refused() {
        let outcome = ran("block -e -g");
        assert_eq!(outcome.status, 2);
        assert_eq!(
            outcome.errors,
            "block: Can not specify scope when removing block\n"
        );
        let outcome = ran("block -e");
        assert_eq!(outcome.status, 1);
        assert_eq!(outcome.errors, "block: No blocks defined\n");
    }

    /// Verifies: REQ-SHELL-22. Technique: partition. Oracle: specification.
    #[test]
    fn block_options_it_does_not_know_are_refused() {
        let outcome = ran("block -x");
        assert_eq!(outcome.status, 2);
        assert_eq!(outcome.errors, "block: -x: unknown option\n");
        let outcome = ran("block --global=yes");
        assert_eq!(outcome.status, 2);
        assert_eq!(
            outcome.errors,
            "block: --global=yes: option does not take an argument\n"
        );
    }

    /// Verifies: REQ-SHELL-343. Technique: partition. Oracle: specification.
    #[test]
    fn block_help_asks_the_help_printer_for_block() {
        let outcome = ran(
            "function __fish_print_help; echo help for $argv; end; block --help; \
             set -l answered $status; functions -e __fish_print_help; echo $answered",
        );
        assert_eq!(outcome.output, "help for block\n0\n");
    }
}
