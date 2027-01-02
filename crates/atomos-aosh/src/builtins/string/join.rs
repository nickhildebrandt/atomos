// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/string/join.rs`; its names by atomos's
//! rules, its items documented and its tests by what they show.
//!
//! `string join` and `string join0`: the inputs written as one line, a
//! separator between each two -- `join0`'s a NUL, after the last too.

use super::{OptionRefused, StringSubCommand, arguments};
use crate::builtins::prelude::*;
use crate::error_text;

/// `string join`'s and `string join0`'s switches and separator.
pub(super) struct Join<'args> {
    /// `--quiet`: nothing written, the status alone.
    quiet: bool,
    /// `--no-empty`: empty inputs left out.
    no_empty: bool,
    /// Whether it is `join0`, which takes no separator and ends in a NUL.
    pub(super) is_join0: bool,
    /// The separator, `join`'s first argument.
    sep: &'args wstr,
}

impl Default for Join<'_> {
    fn default() -> Self {
        Self {
            quiet: false,
            no_empty: false,
            is_join0: false,
            sep: L!("\0"),
        }
    }
}

impl<'args> StringSubCommand<'args> for Join<'args> {
    const LONG_OPTIONS: &'static [WOption<'static>] = &[
        wopt(L!("quiet"), NoArgument, 'q'),
        wopt(L!("no-empty"), NoArgument, 'n'),
    ];
    const SHORT_OPTIONS: &'static wstr = L!("qn");

    fn parse_opt(
        &mut self,
        option: char,
        _argument: Option<&wstr>,
    ) -> Result<(), OptionRefused<'_>> {
        match option {
            'q' => self.quiet = true,
            'n' => self.no_empty = true,
            _ => return Err(OptionRefused::UnknownOption),
        }
        Ok(())
    }

    fn take_args(
        &mut self,
        optind: &mut usize,
        args: &[&'args wstr],
        streams: &mut IoStreams,
    ) -> Result<(), ErrorCode> {
        if self.is_join0 {
            return Ok(());
        }

        let cmd = L!("string");
        let subcmd = args[0];

        let Some(arg) = args.get(*optind).copied() else {
            error_text!(Error::MISSING_ARG)
                .subcmd(cmd, subcmd)
                .finish(streams);
            return Err(STATUS_INVALID_ARGS);
        };
        *optind += 1;
        self.sep = arg;

        Ok(())
    }

    fn handle(
        &mut self,
        _parser: &mut Parser,
        streams: &mut IoStreams,
        optind: &mut usize,
        args: &[&wstr],
    ) -> Result<(), ErrorCode> {
        let sep = self.sep;
        let mut joined = 0usize;
        let mut print_trailing_newline = true;
        for InputValue { arg, want_newline } in arguments(args, optind, streams) {
            if !self.quiet {
                if self.no_empty && arg.is_empty() {
                    continue;
                }

                if joined > 0 {
                    streams.out.append(sep);
                }

                streams.out.append(&arg);
            } else if joined > 1 {
                return Ok(());
            }
            joined += 1;
            print_trailing_newline = want_newline;
        }

        if joined > 0 && !self.quiet {
            if self.is_join0 {
                streams.out.append('\0');
            } else if print_trailing_newline {
                streams.out.append('\n');
            }
        }

        if joined > 1 {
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

    /// Verifies: REQ-SHELL-144. Technique: partition. Oracle: specification.
    /// fish's `doc_src/cmds/string-join.rst`: the inputs joined by the
    /// separator; status 0 only where two or more were joined; a missing
    /// separator refused.
    #[test]
    fn join_writes_its_inputs_with_the_separator_between() {
        each_holds(&[
            (&["join"], STATUS_INVALID_ARGS, ""),
            (&["join", ""], STATUS_CMD_ERROR, ""),
            (&["join", "", "", "", ""], STATUS_CMD_OK, "\n"),
            (&["join", "", "a", "b", "c"], STATUS_CMD_OK, "abc\n"),
            (
                &["join", ".", "fishshell", "com"],
                STATUS_CMD_OK,
                "fishshell.com\n",
            ),
            (&["join", "/", "usr"], STATUS_CMD_ERROR, "usr\n"),
            (
                &["join", "/", "usr", "local", "bin"],
                STATUS_CMD_OK,
                "usr/local/bin\n",
            ),
            (
                &["join", "...", "3", "2", "1"],
                STATUS_CMD_OK,
                "3...2...1\n",
            ),
            (&["join", "-q"], STATUS_INVALID_ARGS, ""),
            (&["join", "-q", "."], STATUS_CMD_ERROR, ""),
            (&["join", "-q", ".", "."], STATUS_CMD_ERROR, ""),
            (&["join", "-q", ".", "a", "b", "c"], STATUS_CMD_OK, ""),
            (
                &["join", "-n", ",", "", "a", "", "b"],
                STATUS_CMD_OK,
                "a,b\n",
            ),
        ]);
        assert_eq!(
            string_with(&["join"]).error,
            "string join: missing argument\n"
        );
    }

    /// Verifies: REQ-SHELL-144. Technique: partition. Oracle: specification.
    /// fish's `doc_src/cmds/string-join0.rst`: the inputs joined by NUL, a NUL
    /// after the last.
    #[test]
    fn join0_ends_each_input_with_a_nul() {
        each_holds(&[
            (&["join0"], STATUS_CMD_ERROR, ""),
            (&["join0", "a", "b"], STATUS_CMD_OK, "a\0b\0"),
            (&["join0", "-q", "a", "b"], STATUS_CMD_OK, ""),
        ]);
    }

    /// Verifies: REQ-SHELL-144. Technique: partition. Oracle: specification.
    /// fish's `doc_src/cmds/string.rst`: a last line of standard input without
    /// its newline is joined and written without one.
    #[test]
    fn join_keeps_a_missing_final_newline_of_standard_input() {
        let answer = script("printf 'a\\nb' | string join +", None);
        assert_eq!(
            (answer.status, answer.output.as_str()),
            (STATUS_CMD_OK, "a+b")
        );
    }
}
