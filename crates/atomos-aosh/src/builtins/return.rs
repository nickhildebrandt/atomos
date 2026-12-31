// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/return.rs`; its panic cut, the refused
//! value named after `--`, its items documented and tests added.
//!
//! The `return` builtin: ends the innermost function, or the script
//! outside of one, with a status (`doc_src/cmds/return.rst`), and the
//! reading of its argument, which `exit` shares.

use std::ops::ControlFlow;

use super::prelude::*;
use crate::{builtins::Error, error_format, error_text};

/// The options of `return`, and of `exit`.
#[derive(Debug, Clone, Copy, Default)]
struct Options {
    print_help: bool,
}

/// The short options of `return`.
const SHORT_OPTS: &wstr = L!("h");
/// The long options of `return`.
const LONG_OPTS: &[WOption] = &[wopt(L!("help"), ArgType::NoArgument, 'h')];

/// Reads the options of `return` or `exit`, and the index of the first
/// argument after them; an unknown option is taken for that argument, as
/// a negative status is written like one.
fn parse_options(
    args: &mut [&wstr],
    parser: &Parser,
    streams: &mut IoStreams,
) -> ControlFlow<ErrorCode, (Options, usize)> {
    let cmd = args[0];
    let mut opts = Options::default();
    let mut w = WGetopter::new(SHORT_OPTS, LONG_OPTS, args);
    while let Some(c) = w.next_opt() {
        match c {
            'h' => opts.print_help = true,
            ';' => {
                builtin_unexpected_argument(parser, streams, cmd, args[w.wopt_index - 1], true);
                return ControlFlow::Break(STATUS_INVALID_ARGS);
            }
            // An unknown option: we would normally invoke builtin_unknown_option() and return
            // an error, but this command tries to read it as a negative return value. No option
            // of `return` takes an argument, so no other answer is given.
            _ => return ControlFlow::Continue((opts, w.wopt_index - 1)),
        }
    }
    ControlFlow::Continue((opts, w.wopt_index))
}

/// Runs `return`: ends the innermost function with the given status, or
/// the last command's; outside of a function it ends the script, but
/// never an interactive Shell.
///
/// # Errors
///
/// The status 2 for more than one argument or one that is no integer, and
/// otherwise the status returned, where it is not 0.
pub fn r#return(parser: &mut Parser, streams: &mut IoStreams, args: &mut [&wstr]) -> BuiltinResult {
    let status = match parse_return_value(args, parser, streams) {
        ControlFlow::Continue(status) => wrapped_status(status),
        ControlFlow::Break(result) => return result,
    };

    let has_function_block = parser
        .blocks_iter_rev()
        .any(crate::parser::Block::is_function_call);

    let status = BuiltinResult::from_dynamic(status);

    // If we're not in a function, exit the current script (but not an interactive shell).
    if !has_function_block {
        if !parser.scope().is_interactive {
            parser.libdata_mut().exit_current_script = true;
        }
        return status;
    }

    // Mark a return in the libdata.
    parser.libdata_mut().returning = true;

    status
}

/// The status a returned value gives: *nix does not support negative return
/// values, but `return` accepts negative literals (`return -1`), so a
/// negative value maps to 256 less its absolute value modulo 256, which
/// keeps `return -1` from giving a status of 0 (in Rust the remainder has
/// the sign of the dividend).
fn wrapped_status(status: i32) -> i32 {
    if status < 0 {
        256 - (status % 256).abs()
    } else {
        status
    }
}

/// Reads the arguments of `return` or `exit`: the status they give, the
/// last command's where there is none, or the result the command ends with
/// at once (its help printed, or its arguments refused).
pub fn parse_return_value(
    args: &mut [&wstr],
    parser: &mut Parser,
    streams: &mut IoStreams,
) -> ControlFlow<BuiltinResult, i32> {
    let cmd = args[0];
    let (opts, optind) = parse_options(args, parser, streams).map_break(BuiltinResult::Err)?;

    if opts.print_help {
        builtin_print_help(parser, streams, cmd);
        return ControlFlow::Break(Ok(SUCCESS));
    }
    if optind + 1 < args.len() {
        error_text!(Error::TOO_MANY_ARGUMENTS)
            .cmd(cmd)
            .full_trailer(parser)
            .finish(streams);
        return ControlFlow::Break(Err(STATUS_INVALID_ARGS));
    }
    let Some(&argument) = args.get(optind) else {
        return ControlFlow::Continue(parser.last_status());
    };
    if let Ok(status) = fish_wcstoi(argument) {
        return ControlFlow::Continue(status);
    }
    error_format!(Error::NOT_NUMBER, argument)
        .cmd(cmd)
        .full_trailer(parser)
        .finish(streams);
    ControlFlow::Break(Err(STATUS_INVALID_ARGS))
}

#[cfg(test)]
mod tests {
    use super::wrapped_status;
    use crate::builtins::tests::{Shell, ran};

    /// Verifies: REQ-SHELL-16. Technique: partition. Oracle: specification.
    #[test]
    fn return_ends_the_function_with_its_code_or_the_last_status() {
        let outcome = ran(
            "function g2_returns; echo in; return $argv; echo after; end; \
             g2_returns 5; echo $status; false; g2_returns; echo $status; \
             g2_returns 0; echo $status; functions -e g2_returns",
        );
        assert_eq!(outcome.output, "in\n5\nin\n0\nin\n0\n");
        let outcome = ran(
            "function g2_returns_last; false; return; end; g2_returns_last; echo $status; \
                 functions -e g2_returns_last",
        );
        assert_eq!(outcome.output, "1\n");
    }

    /// Verifies: REQ-SHELL-16. Technique: boundary. Oracle: specification.
    #[test]
    fn a_negative_return_value_never_maps_to_zero() {
        let outcome = ran(
            "function g2_negative; return $argv; end; for i in -1 -255 -257; g2_negative $i; echo $status; end; \
             functions -e g2_negative",
        );
        assert_eq!(outcome.output, "255\n1\n255\n");
        for value in -550..0 {
            assert_ne!(wrapped_status(value), 0, "{value}");
        }
        assert_eq!(wrapped_status(i32::MIN), 256);
        assert_eq!(wrapped_status(7), 7);
    }

    /// Verifies: REQ-SHELL-16. Technique: partition. Oracle: specification.
    #[test]
    fn return_outside_a_function_ends_the_script() {
        let outcome = ran("echo foo; return 2; echo bar");
        assert_eq!((outcome.output.as_str(), outcome.status), ("foo\n", 2));
    }

    /// Verifies: REQ-SHELL-16. Technique: partition. Oracle: specification.
    #[test]
    fn return_outside_a_function_does_not_end_an_interactive_shell() {
        let mut shell = Shell::new();
        let _interactive = shell
            .parser()
            .push_scope(|scope| scope.is_interactive = true);
        let outcome = shell.ran("echo foo; return 3; echo bar");
        assert_eq!(outcome.output, "foo\nbar\n");
    }

    /// Verifies: REQ-SHELL-17. Technique: partition. Oracle: specification.
    #[test]
    fn return_with_too_many_arguments_or_no_integer_is_refused() {
        let outcome = ran(
            "function g2_refused; return 1 2; end; g2_refused; echo $status; functions -e g2_refused",
        );
        assert_eq!(outcome.output, "2\n");
        assert!(
            outcome.errors.starts_with("return: too many arguments\n"),
            "{}",
            outcome.errors
        );
        assert!(
            outcome
                .errors
                .contains("(Type 'return --help' for related documentation)")
        );
        let outcome = ran(
            "function g2_refused; return abc; end; g2_refused; echo $status; functions -e g2_refused",
        );
        assert_eq!(outcome.output, "2\n");
        assert!(
            outcome.errors.starts_with("return: abc: invalid integer\n"),
            "{}",
            outcome.errors
        );
        let outcome = ran(
            "function g2_refused; return --help=x; end; g2_refused; echo $status; functions -e g2_refused",
        );
        assert_eq!(outcome.output, "2\n");
        assert!(
            outcome
                .errors
                .starts_with("return: --help=x: option does not take an argument\n"),
            "{}",
            outcome.errors
        );
    }

    /// Verifies: REQ-SHELL-17. Technique: partition. Oracle: specification, section 6 (a
    /// message names the argument at fault); fish named the first argument, here `--`.
    #[test]
    fn a_refused_return_value_is_named_even_after_the_options_end() {
        let outcome = ran(
            "function g2_refused; return -- abc; end; g2_refused; echo $status; functions -e g2_refused",
        );
        assert_eq!(outcome.output, "2\n");
        assert!(
            outcome.errors.starts_with("return: abc: invalid integer\n"),
            "{}",
            outcome.errors
        );
    }

    /// Verifies: REQ-SHELL-343, REQ-SHELL-476. Technique: partition. Oracle: specification.
    /// `-h` prints the builtin's page, compiled in from `doc_src`, and does
    /// not return.
    #[test]
    fn return_help_prints_its_page() {
        let outcome = ran("function g2_help; return -h; echo after; end; g2_help; \
             set -l answered $status; functions -e g2_help; echo $answered");
        assert_eq!(
            outcome.output,
            format!("{}after\n0\n", crate::builtins::page("return").text)
        );
    }
}
