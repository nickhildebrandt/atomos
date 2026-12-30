// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/string/repeat.rs`; its names by atomos's
//! rules, its `unwrap` cut, its overflowing length saturated and tests added.
//!
//! `string repeat`: each input repeated a count of times, or up to a
//! length of characters, or both, whichever ends first.

use super::{OptionRefused, StringSubCommand, arguments};
use crate::builtins::prelude::*;
use crate::error_format;

/// `string repeat`'s switches.
#[derive(Default)]
pub(super) struct Repeat {
    /// `--count`, or the first argument: the times each input is repeated.
    count: Option<usize>,
    /// `--max`: the characters written at most.
    max: Option<usize>,
    /// `--quiet`: nothing written, the status alone.
    quiet: bool,
    /// `--no-newline`: no newline after the last.
    no_newline: bool,
}

impl StringSubCommand<'_> for Repeat {
    const LONG_OPTIONS: &'static [WOption<'static>] = &[
        wopt(L!("count"), RequiredArgument, 'n'),
        wopt(L!("max"), RequiredArgument, 'm'),
        wopt(L!("quiet"), NoArgument, 'q'),
        wopt(L!("no-newline"), NoArgument, 'N'),
    ];
    const SHORT_OPTIONS: &'static wstr = L!("n:m:qN");

    fn parse_opt(
        &mut self,
        option: char,
        argument: Option<&wstr>,
    ) -> Result<(), OptionRefused<'_>> {
        match (option, argument) {
            ('n', Some(argument)) => {
                self.count = Some(
                    Self::parse_arg_number(argument)?
                        .try_into()
                        .map_err(|_| error_format!("Invalid count value '%s'", argument))?,
                );
            }
            ('m', Some(argument)) => {
                self.max = Some(
                    Self::parse_arg_number(argument)?
                        .try_into()
                        .map_err(|_| error_format!(Error::INVALID_MAX_VALUE, argument))?,
                );
            }
            ('q', _) => self.quiet = true,
            ('N', _) => self.no_newline = true,
            _ => return Err(OptionRefused::UnknownOption),
        }
        Ok(())
    }

    fn take_args(
        &mut self,
        optind: &mut usize,
        args: &[&'_ wstr],
        streams: &mut IoStreams,
    ) -> Result<(), ErrorCode> {
        if self.count.is_some() || self.max.is_some() {
            return Ok(());
        }

        let cmd = L!("string");
        let subcmd = args[0];

        let Some(arg) = args.get(*optind) else {
            error_format!(Error::MISSING_ARG)
                .subcmd(cmd, subcmd)
                .finish(streams);
            return Err(STATUS_INVALID_ARGS);
        };
        *optind += 1;

        let Ok(Ok(count)) = fish_wcstol(arg).map(TryInto::try_into) else {
            error_format!("Invalid count value '%s'", arg)
                .subcmd(cmd, subcmd)
                .finish(streams);
            return Err(STATUS_INVALID_ARGS);
        };

        self.count = Some(count);
        Ok(())
    }

    fn handle(
        &mut self,
        _parser: &mut Parser,
        streams: &mut IoStreams,
        optind: &mut usize,
        args: &[&wstr],
    ) -> Result<(), ErrorCode> {
        let max = self.max.unwrap_or_default();
        let count = self.count.unwrap_or_default();

        // Neither a count nor a maximum: status 1 and no message, as fish
        // 4.10.0 answers it (`string-repeat.rst` names no refusal).
        if max == 0 && count == 0 {
            return Err(STATUS_CMD_ERROR);
        }

        let mut all_empty = true;
        let mut first = true;
        let mut print_trailing_newline = true;

        for InputValue { arg, want_newline } in arguments(args, optind, streams) {
            print_trailing_newline = want_newline;
            if arg.is_empty() {
                continue;
            }

            all_empty = false;

            if self.quiet {
                // Early out if we can - see fish-shell issue 7495.
                return Ok(());
            }

            if !first {
                streams.out.append('\n');
            }
            first = false;

            // The maximum size of the string is either the "max" characters,
            // or it's the "count" repetitions, whichever ends up lower; a
            // count whose repetitions no length holds is written until the
            // output's reader stops, as an endless one would be.
            let max_repeat_len = arg.len().saturating_mul(count);
            let max = if max == 0 || (count > 0 && max_repeat_len < max) {
                max_repeat_len
            } else {
                max
            };

            // Reserve a string to avoid writing constantly.
            // 1500 characters, chosen by fish without a measurement; 500
            // performed slightly worse there.
            let chunk_size = 1500;
            // The + word length is so we don't have to hit the chunk size exactly,
            // which would require us to restart in the middle of the string.
            // E.g. imagine repeating "12345678". The first chunk is hit after a last "1234",
            // so we would then have to restart by appending "5678", which requires a substring.
            // So let's not bother.
            //
            // Unless of course we don't even print the entire word, in which case we just need max.
            let mut chunk = WString::with_capacity(max.min(chunk_size + arg.len()));

            let mut i = max;
            while i > 0 {
                if i >= arg.len() {
                    chunk.push_utfstr(&arg);
                } else {
                    chunk.push_utfstr(arg.slice_to(i));
                    break;
                }

                i -= arg.len();

                if chunk.len() >= chunk_size {
                    // We hit the chunk size, write it repeatedly until we can't anymore.
                    streams.out.append(&chunk);
                    while i >= chunk.len() {
                        streams.out.append(&chunk);
                        // We can easily be asked to write *a lot* of data,
                        // so we need to check every so often if the pipe has been closed.
                        // If we didn't, running `string repeat -n LARGENUMBER foo | pv`
                        // and pressing ctrl-c seems to hang.
                        if streams.out.flush_and_check_error() != STATUS_CMD_OK {
                            return Err(STATUS_CMD_ERROR);
                        }
                        i -= chunk.len();
                    }
                    chunk.clear();
                }
            }

            // Flush the remainder.
            if !chunk.is_empty() {
                streams.out.append(&chunk);
            }
        }

        // Historical behaviour is to never append a newline if all strings were empty.
        if !self.quiet && !self.no_newline && !all_empty && print_trailing_newline {
            streams.out.append('\n');
        }

        if all_empty {
            Err(STATUS_CMD_ERROR)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::builtins::prelude::*;
    use crate::builtins::shared::tests::script;
    use crate::builtins::string::tests::{each_holds, string_with};

    /// Verifies: REQ-SHELL-151. Technique: partition, boundary. Oracle: specification.
    /// fish's `doc_src/cmds/string-repeat.rst` and `tests/checks/string.fish`:
    /// each input repeated `--count` times or up to `--max` characters,
    /// whichever ends first; an empty input writes nothing, and status 1
    /// where every input was empty or neither count nor max is above nought.
    #[test]
    fn repeat_writes_each_input_its_count_or_up_to_its_maximum() {
        each_holds(&[
            (&["repeat", "-n", "2", "foo"], STATUS_CMD_OK, "foofoo\n"),
            (&["repeat", "2", "foo"], STATUS_CMD_OK, "foofoo\n"),
            (&["repeat", "-n2", "-q", "foo"], STATUS_CMD_OK, ""),
            (&["repeat", "-n0", "foo"], STATUS_CMD_ERROR, ""),
            (&["repeat", "-n0"], STATUS_CMD_ERROR, ""),
            (&["repeat", "-m0"], STATUS_CMD_ERROR, ""),
            (
                &["repeat", "-n1", "-N", "there is "],
                STATUS_CMD_OK,
                "there is ",
            ),
            (&["repeat", "-n10", "-m4", "foo"], STATUS_CMD_OK, "foof\n"),
            (
                &["repeat", "-n10", "--max", "5", "foo"],
                STATUS_CMD_OK,
                "foofo\n",
            ),
            (
                &["repeat", "-n3", "-m20", "foo"],
                STATUS_CMD_OK,
                "foofoofoo\n",
            ),
            (&["repeat", "-m4", "foo"], STATUS_CMD_OK, "foof\n"),
            (
                &["repeat", "-n", "5", "a", "b", "c"],
                STATUS_CMD_OK,
                "aaaaa\nbbbbb\nccccc\n",
            ),
            (&["repeat", "-n", "5", ""], STATUS_CMD_ERROR, ""),
        ]);
    }

    /// Verifies: REQ-SHELL-151. Technique: boundary. Oracle: specification.
    /// fish's `doc_src/cmds/string-repeat.rst`: a repetition longer than the
    /// Shell's chunk of 1,500 characters is written whole.
    #[test]
    fn repeat_writes_a_long_repetition_whole() {
        let answer = string_with(&["repeat", "-n", "1000", "abc"]);
        assert_eq!(answer.status, STATUS_CMD_OK);
        assert_eq!(answer.output, format!("{}\n", "abc".repeat(1000)));
        let cut = string_with(&["repeat", "-m", "3001", "ab"]);
        assert_eq!(cut.output, format!("{}a\n", "ab".repeat(1500)));
    }

    /// Verifies: REQ-SHELL-151. Technique: boundary. Oracle: specification.
    /// A count whose repetitions no length holds -- three characters
    /// 6148914691236517206 times are 2^64 + 2 -- is no short one: with a
    /// maximum, the maximum's characters are written, not the two a
    /// wrapped length would leave.
    #[test]
    fn repeat_of_a_count_past_every_length_writes_up_to_its_maximum() {
        let answer = string_with(&["repeat", "-n", "6148914691236517206", "-m", "7", "abc"]);
        assert_eq!(answer.status, STATUS_CMD_OK);
        assert_eq!(answer.output, "abcabca\n");
    }

    /// Verifies: REQ-SHELL-151. Technique: fault-injection. Oracle: specification.
    /// fish's `string.rs` ("we need to check every so often if the pipe has
    /// been closed"): a repetition whose output takes no more -- a file on a
    /// full device, /dev/full (null(4)) -- stops with status 1.
    #[test]
    fn repeat_stops_where_its_output_takes_no_more() {
        let answer = script("string repeat -n 100000 ab > /dev/full; echo $status", None);
        assert_eq!(answer.output, "1\n", "{answer:?}");
    }

    /// Verifies: REQ-SHELL-151. Technique: partition. Oracle: specification.
    /// fish's `tests/checks/string.fish`: a missing, negative or non-numeric
    /// count or maximum is refused with status 2.
    #[test]
    fn repeat_refuses_a_count_or_maximum_it_cannot_use() {
        for (arguments, error) in [
            (&["repeat"][..], "string repeat: missing argument\n"),
            (
                &["repeat", "foo"],
                "string repeat: Invalid count value 'foo'\n",
            ),
            (&["repeat", ""], "string repeat: Invalid count value ''\n"),
            (
                &["repeat", "-n-1", "foo"],
                "string repeat: Invalid count value '-1'\n",
            ),
            (
                &["repeat", "-m-1", "foo"],
                "string repeat: Invalid max value '-1'\n",
            ),
            (
                &["repeat", "-n", "notanumber", "foo"],
                "string repeat: notanumber: invalid integer\n",
            ),
            (
                &["repeat", "-m", "notanumber", "foo"],
                "string repeat: notanumber: invalid integer\n",
            ),
        ] {
            let answer = string_with(arguments);
            assert_eq!(
                (answer.status, answer.error.as_str()),
                (STATUS_INVALID_ARGS, error)
            );
        }
    }

    /// Verifies: REQ-SHELL-151. Technique: partition. Oracle: specification.
    /// fish's `tests/checks/string.fish`: `echo foo | string repeat -n 2`, and
    /// a last line of standard input without its newline written without
    /// one.
    #[test]
    fn repeat_reads_standard_input_line_by_line() {
        let answer = script("printf 'foo\\nab' | string repeat -n 2", None);
        assert_eq!(
            (answer.status, answer.output.as_str()),
            (STATUS_CMD_OK, "foofoo\nabab")
        );
        let empty = script("string repeat -n 5 --max 4 123 '' 789", None);
        assert_eq!(
            (empty.status, empty.output.as_str()),
            (STATUS_CMD_OK, "1231\n7897\n")
        );
    }
}
