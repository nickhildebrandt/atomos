// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/contains.rs`; the `panic!` arm cut, its
//! names by atomos's rules and its test added.
//!
//! The `contains` builtin: whether a key is among the values after it,
//! and where (`doc_src/cmds/contains.rst`).

use super::prelude::*;
use crate::error_text;

/// What `contains`'s options ask.
#[derive(Debug, Clone, Copy, Default)]
struct Options {
    print_help: bool,
    print_index: bool,
}

const SHORT_OPTS: &wstr = L!("+hi");
const LONG_OPTS: &[WOption] = &[
    wopt(L!("help"), ArgType::NoArgument, 'h'),
    wopt(L!("index"), ArgType::NoArgument, 'i'),
];

/// Reads `contains`'s options, which stand before the key, and gives back
/// what they ask and the index of the key.
fn parse_options(
    args: &mut [&wstr],
    parser: &Parser,
    streams: &mut IoStreams,
) -> Result<(Options, usize), ErrorCode> {
    let cmd = args[0];
    let mut opts = Options::default();

    let mut w = WGetopter::new(SHORT_OPTS, LONG_OPTS, args);
    while let Some(c) = w.next_opt() {
        match c {
            'h' => opts.print_help = true,
            'i' => opts.print_index = true,
            ';' => {
                builtin_unexpected_argument(parser, streams, cmd, args[w.wopt_index - 1], false);
                return Err(STATUS_INVALID_ARGS);
            }
            // '?', an unknown option: the only other answer WGetopter gives.
            _ => {
                builtin_unknown_option(parser, streams, cmd, args[w.wopt_index - 1], false);
                return Err(STATUS_INVALID_ARGS);
            }
        }
    }

    Ok((opts, w.wopt_index))
}

/// Runs `contains`: succeeds where the key is one of the values after it,
/// printing its index from 1 where `--index` asks.
///
/// # Errors
///
/// 1 where the key is not among the values or no key is given; 2 for an
/// option it refuses.
pub fn contains(parser: &mut Parser, streams: &mut IoStreams, args: &mut [&wstr]) -> BuiltinResult {
    let cmd = args[0];

    let (opts, optind) = parse_options(args, parser, streams)?;

    if opts.print_help {
        builtin_print_help(parser, streams, cmd);
        return Ok(SUCCESS);
    }

    let Some((needle, values)) = args[optind..].split_first() else {
        error_text!("Key not specified").cmd(cmd).finish(streams);
        return Err(STATUS_CMD_ERROR);
    };
    let Some(index) = values.iter().position(|value| value == needle) else {
        return Err(STATUS_CMD_ERROR);
    };
    if opts.print_index {
        streams.out.appendln(&(index + 1).to_wstring());
    }
    Ok(SUCCESS)
}

#[cfg(test)]
mod tests {
    use crate::builtins::tests::ran;

    /// Verifies: REQ-SHELL-155. Technique: partition. Oracle: specification.
    #[test]
    fn contains_succeeds_only_where_the_key_is_among_the_values() {
        let ran = ran(
            "contains cat dog cat; echo $status; contains cat dog; echo $status; \
             contains cat; echo $status; contains cat Cat cats; echo $status",
        );
        assert_eq!(ran.output, "0\n1\n1\n1\n");
    }

    /// Verifies: REQ-SHELL-155. Technique: partition. Oracle: specification.
    #[test]
    fn index_prints_the_first_match_s_place_counted_from_one() {
        let ran =
            ran("contains -i b a b c b; contains --index c a b c; contains -i x a; echo $status");
        assert_eq!(ran.output, "2\n3\n1\n");
    }

    /// Verifies: REQ-SHELL-155. Technique: partition. Oracle: specification.
    #[test]
    fn every_argument_after_the_key_is_a_value_dashes_included() {
        let ran = ran("contains -i foo -q -- foo; contains -- -q a -q; echo $status");
        assert_eq!(ran.output, "3\n0\n");
    }

    /// Verifies: REQ-SHELL-157. Technique: partition. Oracle: specification.
    #[test]
    fn no_key_is_refused_with_its_message() {
        let ran = ran("contains; echo $status; contains -i; echo $status");
        assert_eq!(ran.output, "1\n1\n");
        assert_eq!(
            ran.errors.matches("Key not specified").count(),
            2,
            "{}",
            ran.errors
        );
    }

    /// Verifies: REQ-SHELL-353. Technique: partition. Oracle: specification.
    #[test]
    fn unknown_options_and_arguments_to_options_are_refused() {
        for script in ["contains -x a a", "contains --index=1 a a"] {
            let ran = ran(script);
            assert_eq!((ran.output.as_str(), ran.status), ("", 2), "{script}");
            assert!(!ran.errors.is_empty(), "{script}");
        }
    }

    /// Verifies: REQ-SHELL-364. Technique: partition. Oracle: specification.
    #[test]
    fn help_shows_the_command_s_help() {
        let ran = ran(
            "function __fish_print_help; echo help for $argv; end; contains -h a a\
             ; set -l answered $status; functions -e __fish_print_help; echo $answered",
        );
        assert_eq!(
            (ran.output.as_str(), ran.status),
            ("help for contains\n0\n", 0)
        );
    }
}
