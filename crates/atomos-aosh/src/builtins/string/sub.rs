// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/string/sub.rs`; its names by atomos's
//! rules, its `unwrap` and casts cut, English only, and its tests by what they
//! show.
//!
//! `string sub`: the part of each input from a start, to an end or of a
//! length, each counted in characters, a negative one from the end.

use std::num::NonZeroI64;

use super::{OptionRefused, StringSubCommand, arguments};
use crate::builtins::prelude::*;
use crate::error_format;

/// `string sub`'s switches.
#[derive(Default)]
pub(super) struct Sub {
    /// `--length`: the characters taken.
    length: Option<usize>,
    /// `--quiet`: nothing written, the status alone.
    quiet: bool,
    /// `--start`: the first character taken, from one, a negative one
    /// counted from the end.
    start: Option<NonZeroI64>,
    /// `--end`: the last character taken, counted as the start is.
    end: Option<NonZeroI64>,
}

/// A count of characters from the end of a text of `length`, as a place:
/// `length` less the count, nought where the count is the longer.
fn from_end(length: usize, count: i64) -> usize {
    length.saturating_sub(usize::try_from(count.unsigned_abs()).unwrap_or(usize::MAX))
}

/// A place counted from one as a place counted from nought.
fn from_one(place: i64) -> usize {
    usize::try_from(place).unwrap_or(usize::MAX)
}

impl StringSubCommand<'_> for Sub {
    const LONG_OPTIONS: &'static [WOption<'static>] = &[
        wopt(L!("length"), RequiredArgument, 'l'),
        wopt(L!("start"), RequiredArgument, 's'),
        wopt(L!("end"), RequiredArgument, 'e'),
        wopt(L!("quiet"), NoArgument, 'q'),
    ];
    const SHORT_OPTIONS: &'static wstr = L!("l:qs:e:");

    fn parse_opt(
        &mut self,
        option: char,
        argument: Option<&wstr>,
    ) -> Result<(), OptionRefused<'_>> {
        match (option, argument) {
            ('l', Some(argument)) => {
                self.length = Some(
                    Self::parse_arg_number(argument)?
                        .try_into()
                        .map_err(|_| error_format!("Invalid length value '%s'", argument))?,
                );
            }
            ('s', Some(argument)) => {
                self.start = Some(
                    Self::parse_arg_number(argument)?
                        .try_into()
                        .map_err(|_| error_format!("Invalid start value '%s'", argument))?,
                );
            }
            ('e', Some(argument)) => {
                self.end = Some(
                    Self::parse_arg_number(argument)?
                        .try_into()
                        .map_err(|_| error_format!("Invalid end value '%s'", argument))?,
                );
            }
            ('q', _) => self.quiet = true,
            _ => return Err(OptionRefused::UnknownOption),
        }
        Ok(())
    }

    fn handle(
        &mut self,
        _parser: &mut Parser,
        streams: &mut IoStreams,
        optind: &mut usize,
        args: &[&wstr],
    ) -> Result<(), ErrorCode> {
        let cmd = L!("string");
        let subcmd = args[0];
        if self.length.is_some() && self.end.is_some() {
            error_format!(
                Error::INVALID_OPT_COMBO_WITH_CTX,
                L!("--end and --length are mutually exclusive")
            )
            .subcmd(cmd, subcmd)
            .finish(streams);
            return Err(STATUS_INVALID_ARGS);
        }

        let mut written = 0;
        for InputValue { arg, want_newline } in arguments(args, optind, streams) {
            let start: usize = match self.start.map_or(0, i64::from) {
                place @ 1.. => from_one(place - 1),
                0 => 0,
                place => from_end(arg.len(), place),
            }
            .clamp(0, arg.len());

            let count = {
                let to_end = self
                    .end
                    .map(|end| match i64::from(end) {
                        // end can never be 0
                        place @ 1.. => from_one(place),
                        place => from_end(arg.len(), place),
                    })
                    .map(|end| end.saturating_sub(start));

                self.length.or(to_end).unwrap_or(arg.len())
            };

            if !self.quiet {
                streams
                    .out
                    .append(&arg[start..usize::min(start + count, arg.len())]);
                if want_newline {
                    streams.out.append('\n');
                }
            }
            written += 1;
            if self.quiet {
                return Ok(());
            }
        }

        if written > 0 {
            Ok(())
        } else {
            Err(STATUS_CMD_ERROR)
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::builtins::prelude::*;
    use crate::builtins::shared::tests::script;
    use crate::builtins::string::tests::{each_holds, string_with};

    /// Verifies: REQ-SHELL-160. Technique: partition, boundary. Oracle: specification.
    /// fish's `doc_src/cmds/string-sub.rst` and `tests/checks/string.fish`:
    /// the part from `--start` (from one, a negative one from the end) of
    /// `--length` characters or to `--end`, clamped to the input.
    #[test]
    fn sub_writes_the_part_of_each_input_asked_for() {
        each_holds(&[
            (&["sub"], STATUS_CMD_ERROR, ""),
            (&["sub", "abcde"], STATUS_CMD_OK, "abcde\n"),
            (&["sub", "-l", "x", "abcde"], STATUS_INVALID_ARGS, ""),
            (&["sub", "-s", "x", "abcde"], STATUS_INVALID_ARGS, ""),
            (&["sub", "-l0", "abcde"], STATUS_CMD_OK, "\n"),
            (&["sub", "-l2", "abcde"], STATUS_CMD_OK, "ab\n"),
            (&["sub", "-l5", "abcde"], STATUS_CMD_OK, "abcde\n"),
            (&["sub", "-l6", "abcde"], STATUS_CMD_OK, "abcde\n"),
            (&["sub", "-l-1", "abcde"], STATUS_INVALID_ARGS, ""),
            (&["sub", "-s0", "abcde"], STATUS_INVALID_ARGS, ""),
            (&["sub", "-s1", "abcde"], STATUS_CMD_OK, "abcde\n"),
            (&["sub", "-s5", "abcde"], STATUS_CMD_OK, "e\n"),
            (&["sub", "-s6", "abcde"], STATUS_CMD_OK, "\n"),
            (&["sub", "-s-1", "abcde"], STATUS_CMD_OK, "e\n"),
            (&["sub", "-s-5", "abcde"], STATUS_CMD_OK, "abcde\n"),
            (&["sub", "-s-6", "abcde"], STATUS_CMD_OK, "abcde\n"),
            (&["sub", "-s1", "-l0", "abcde"], STATUS_CMD_OK, "\n"),
            (&["sub", "-s1", "-l1", "abcde"], STATUS_CMD_OK, "a\n"),
            (&["sub", "-s2", "-l2", "abcde"], STATUS_CMD_OK, "bc\n"),
            (&["sub", "-s-1", "-l1", "abcde"], STATUS_CMD_OK, "e\n"),
            (&["sub", "-s-1", "-l2", "abcde"], STATUS_CMD_OK, "e\n"),
            (&["sub", "-s-3", "-l2", "abcde"], STATUS_CMD_OK, "cd\n"),
            (&["sub", "-s-3", "-l4", "abcde"], STATUS_CMD_OK, "cde\n"),
            (&["sub", "--end=3", "abcde"], STATUS_CMD_OK, "abc\n"),
            (&["sub", "--end=-4", "abcde"], STATUS_CMD_OK, "a\n"),
            (
                &["sub", "--start=2", "--end=-2", "abcde"],
                STATUS_CMD_OK,
                "bc\n",
            ),
            (
                &["sub", "-s", "-5", "-e", "-2", "abcdefgh"],
                STATUS_CMD_OK,
                "def\n",
            ),
            (
                &["sub", "-s", "-100", "-e", "-2", "abcde"],
                STATUS_CMD_OK,
                "abc\n",
            ),
            (
                &["sub", "-s", "-5", "-e", "2", "abcde"],
                STATUS_CMD_OK,
                "ab\n",
            ),
            (
                &["sub", "-s", "-50", "-e", "-100", "abcde"],
                STATUS_CMD_OK,
                "\n",
            ),
            (
                &["sub", "-s", "2", "-e", "-5", "abcde"],
                STATUS_CMD_OK,
                "\n",
            ),
            (&["sub", "-q"], STATUS_CMD_ERROR, ""),
            (&["sub", "-q", "abcde"], STATUS_CMD_OK, ""),
        ]);
    }

    /// Verifies: REQ-SHELL-160. Technique: partition. Oracle: specification.
    /// fish's `tests/checks/string.fish`: a negative length, an end of nought
    /// and `--end` with `--length` are refused.
    #[test]
    fn sub_refuses_a_length_or_end_it_cannot_use() {
        for (arguments, error) in [
            (
                &["sub", "--length=-1", "abcde"][..],
                "string sub: Invalid length value '-1'\n",
            ),
            (
                &["sub", "--start=0", "abcde"],
                "string sub: Invalid start value '0'\n",
            ),
            (
                &["sub", "--end=0", "abcde"],
                "string sub: Invalid end value '0'\n",
            ),
            (
                &["sub", "-s", "2", "-e", "-5", "-l", "3", "abcde"],
                "string sub: invalid option combination, --end and --length are mutually exclusive\n",
            ),
        ] {
            let answer = string_with(arguments);
            assert_eq!(
                (answer.status, answer.error.as_str()),
                (STATUS_INVALID_ARGS, error)
            );
        }
    }

    /// Verifies: REQ-SHELL-160. Technique: partition. Oracle: specification.
    /// fish's `doc_src/cmds/string.rst`: a last line of standard input without
    /// its newline is written without one.
    #[test]
    fn sub_keeps_a_missing_final_newline_of_standard_input() {
        let answer = script("printf 'abc\\ndef' | string sub -l 2", None);
        assert_eq!(
            (answer.status, answer.output.as_str()),
            (STATUS_CMD_OK, "ab\nde")
        );
    }
}
