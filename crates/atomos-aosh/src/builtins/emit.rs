// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/emit.rs`; the guard against an empty
//! argument list cut, its names by atomos's rules and its test added.
//!
//! The `emit` builtin: fires a generic event, which the functions that
//! handle it receive with its arguments (`doc_src/cmds/emit.rst`).

use super::prelude::*;
use crate::{error_text, event};

/// Runs `emit`: fires the event its first argument names, handing the
/// rest to each of its handlers.
///
/// # Errors
///
/// The status 2 for an unknown option or a missing event name.
pub fn emit(parser: &mut Parser, streams: &mut IoStreams, argv: &mut [&wstr]) -> BuiltinResult {
    let opts = HelpOnlyCmdOpts::read(argv, parser, streams)?;
    let cmd = argv[0];

    if opts.print_help {
        builtin_print_help(parser, streams, cmd);
        return Ok(SUCCESS);
    }

    let Some(event_name) = argv.get(opts.optind) else {
        error_text!("expected event name").cmd(cmd).finish(streams);
        return Err(STATUS_INVALID_ARGS);
    };

    event::fire_generic(
        parser,
        (*event_name).to_owned(),
        argv[opts.optind + 1..]
            .iter()
            .map(|&argument| WString::from(argument))
            .collect(),
    );

    Ok(SUCCESS)
}

#[cfg(test)]
mod tests {
    use crate::builtins::tests::ran;

    /// Verifies: REQ-SHELL-18. Technique: partition. Oracle: specification.
    #[test]
    fn emit_hands_its_arguments_to_every_handler_of_the_event() {
        let outcome = ran(
            "function g2_emit_one --on-event g2_emitted; set -g g2_heard $g2_heard \"one: $argv\"; end; \
             function g2_emit_two --on-event g2_emitted; set -g g2_heard $g2_heard \"two: \"(count $argv); end; \
             emit g2_emitted a 'b c'; set -l emitted $status; emit g2_not_handled x; \
             set -l unhandled $status; string join \\n -- $g2_heard; \
             functions -e g2_emit_one g2_emit_two; set -e g2_heard; echo status: $emitted $unhandled",
        );
        let mut lines: Vec<&str> = outcome.output.lines().collect();
        lines.sort_unstable();
        assert_eq!(lines, ["one: a b c", "status: 0 0", "two: 2"]);
    }

    /// Verifies: REQ-SHELL-344. Technique: partition. Oracle: specification.
    #[test]
    fn emit_without_an_event_name_is_refused() {
        let outcome = ran("emit");
        assert_eq!(outcome.status, 2);
        assert_eq!(outcome.errors, "emit: expected event name\n");
    }

    /// Verifies: REQ-SHELL-344. Technique: partition. Oracle: specification.
    #[test]
    fn emit_with_an_unknown_option_is_refused() {
        let outcome = ran("emit --bogus g2_event");
        assert_eq!(outcome.status, 2);
        assert!(
            outcome.errors.starts_with("emit: --bogus: unknown option"),
            "{}",
            outcome.errors
        );
    }

    /// Verifies: REQ-SHELL-343. Technique: partition. Oracle: specification.
    #[test]
    fn emit_help_asks_the_help_printer_for_emit() {
        let outcome = ran(
            "function __fish_print_help; echo help for $argv; end; emit --help; \
             set -l answered $status; functions -e __fish_print_help; echo $answered",
        );
        assert_eq!(outcome.output, "help for emit\n0\n");
    }
}
