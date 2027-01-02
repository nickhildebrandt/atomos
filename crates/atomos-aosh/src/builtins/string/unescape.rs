// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/string/unescape.rs`; its never-read
//! switch and its `unwrap` cut, its items documented and tests added.
//!
//! `string unescape`: the inverse of `string escape`, each input read in
//! one of the language's styles; an input that is no escaped text is left
//! out.

use atomos_aosh_common::{UnescapeStringStyle, unescape_string};

use super::{OptionRefused, StringSubCommand, arguments};
use crate::builtins::prelude::*;
use crate::error_format;

/// `string unescape`'s switches.
#[derive(Default)]
pub(super) struct Unescape {
    /// `--style`: the style read.
    style: UnescapeStringStyle,
}

impl StringSubCommand<'_> for Unescape {
    const LONG_OPTIONS: &'static [WOption<'static>] = &[
        // Taken and without effect: fish keeps it from its C++ version,
        // and a script that gives it is not refused.
        wopt(L!("no-quoted"), NoArgument, 'n'),
        wopt(L!("style"), RequiredArgument, NON_OPTION_CHAR),
    ];
    const SHORT_OPTIONS: &'static wstr = L!("n");

    fn parse_opt(
        &mut self,
        option: char,
        argument: Option<&wstr>,
    ) -> Result<(), OptionRefused<'_>> {
        match (option, argument) {
            // `--no-quoted` changes nothing (above).
            ('n', _) => {}
            (NON_OPTION_CHAR, Some(argument)) => {
                self.style = argument
                    .try_into()
                    .map_err(|_why| error_format!("Invalid style value '%s'", argument))?;
            }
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
        let mut unescaped_count = 0;
        for InputValue { arg, want_newline } in arguments(args, optind, streams) {
            if let Some(unescaped) = unescape_string(&arg, self.style) {
                streams.out.append(&unescaped);
                if want_newline {
                    streams.out.append('\n');
                }
                unescaped_count += 1;
            }
        }

        if unescaped_count > 0 {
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

    /// Verifies: REQ-SHELL-143. Technique: partition. Oracle: specification.
    /// fish's `doc_src/cmds/string-escape.rst` and `tests/checks/string.fish`:
    /// each style read back, an input that is not properly escaped left out,
    /// nothing unescaped status 1, an unknown style refused with status 2.
    #[test]
    fn unescape_reads_each_style_and_leaves_out_what_is_not_escaped() {
        each_holds(&[
            (&["unescape"], STATUS_CMD_ERROR, ""),
            (&["unescape", "\\cg"], STATUS_CMD_OK, "\x07\n"),
            (&["unescape", "-n", "'a b'"], STATUS_CMD_OK, "a b\n"),
            (
                &["unescape", "--no-quoted", "'a b'"],
                STATUS_CMD_OK,
                "a b\n",
            ),
            (
                &["unescape", "--style=script", "a\\ b\\#c"],
                STATUS_CMD_OK,
                "a b#c\n",
            ),
            (
                &["unescape", "--style=url", "a%20b%23c"],
                STATUS_CMD_OK,
                "a b#c\n",
            ),
            (
                &["unescape", "--style=var", "a_20_b_23_c"],
                STATUS_CMD_OK,
                "a b#c\n",
            ),
            (&["unescape", "--style=var", "abc"], STATUS_CMD_OK, "abc\n"),
            (&["unescape", "--style=url", "a%"], STATUS_CMD_ERROR, ""),
            (
                &["unescape", "--style=unknown-style"],
                STATUS_INVALID_ARGS,
                "",
            ),
        ]);
        assert_eq!(
            string_with(&["unescape", "--style=unknown-style"]).error,
            "string unescape: Invalid style value 'unknown-style'\n"
        );
    }

    /// Verifies: REQ-SHELL-143. Technique: partition. Oracle: specification.
    /// fish's `doc_src/cmds/string.rst`: inputs are read from standard input
    /// one a line, and a last line without its newline is written without
    /// one.
    #[test]
    fn unescape_reads_standard_input_line_by_line() {
        let answer = script("printf '\\\\x41\\nb' | string unescape", None);
        assert_eq!(
            (answer.status, answer.output.as_str()),
            (STATUS_CMD_OK, "A\nb")
        );
    }
}
