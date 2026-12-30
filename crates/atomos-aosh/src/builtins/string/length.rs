// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/string/length.rs`; its names by atomos's
//! rules, its two counts in one loop, its items documented and its tests by
//! what they show.
//!
//! `string length`: each input's length in characters, or with
//! `--visible` each line's width on a terminal.

use super::{OptionRefused, StringSubCommand, arguments, width_without_escapes};
use crate::builtins::prelude::*;

/// `string length`'s switches.
#[derive(Default)]
pub(super) struct Length {
    /// `--quiet`: nothing written, the status alone.
    quiet: bool,
    /// `--visible`: the width of each line, not the count of characters.
    visible: bool,
}

impl StringSubCommand<'_> for Length {
    const LONG_OPTIONS: &'static [WOption<'static>] = &[
        wopt(L!("quiet"), NoArgument, 'q'),
        wopt(L!("visible"), NoArgument, 'V'),
    ];
    const SHORT_OPTIONS: &'static wstr = L!("qV");

    fn parse_opt(
        &mut self,
        option: char,
        _argument: Option<&wstr>,
    ) -> Result<(), OptionRefused<'_>> {
        match option {
            'q' => self.quiet = true,
            'V' => self.visible = true,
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
        let mut nonempty = 0usize;

        for InputValue { arg, .. } in arguments(args, optind, streams) {
            // Visible length only makes sense line-wise; the lengths of the
            // input as a whole are its one line.
            let lengths: Vec<usize> = if self.visible {
                arg.split('\n')
                    .map(|line| {
                        // Carriage-return returns us to the beginning. The longest substring
                        // without carriage-return determines the overall width.
                        line.split('\r')
                            .map(|reset| width_without_escapes(reset, 0))
                            .max()
                            .unwrap_or_default()
                    })
                    .collect()
            } else {
                vec![arg.len()]
            };
            for length in lengths {
                if length > 0 {
                    nonempty += 1;
                }
                if !self.quiet {
                    streams.out.appendln(&length.to_wstring());
                } else if nonempty > 0 {
                    return Ok(());
                }
            }
        }
        if nonempty > 0 {
            Ok(())
        } else {
            Err(STATUS_CMD_ERROR)
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::builtins::prelude::*;
    use crate::builtins::string::tests::each_holds;

    /// Verifies: REQ-SHELL-145. Technique: partition. Oracle: specification.
    /// fish's `doc_src/cmds/string-length.rst`: each input's length in
    /// characters; status 0 where one was not empty.
    #[test]
    fn length_counts_each_input_s_characters() {
        each_holds(&[
            (&["length"], STATUS_CMD_ERROR, ""),
            (&["length", ""], STATUS_CMD_ERROR, "0\n"),
            (&["length", "", "", ""], STATUS_CMD_ERROR, "0\n0\n0\n"),
            (&["length", "a"], STATUS_CMD_OK, "1\n"),
            (&["length", "\u{2008A}"], STATUS_CMD_OK, "1\n"),
            (
                &["length", "um", "dois", "tr\u{ea}s"],
                STATUS_CMD_OK,
                "2\n4\n4\n",
            ),
            (&["length", "-q"], STATUS_CMD_ERROR, ""),
            (&["length", "-q", ""], STATUS_CMD_ERROR, ""),
            (&["length", "-q", "a"], STATUS_CMD_OK, ""),
            (&["length", "-q", "", "a", "b"], STATUS_CMD_OK, ""),
        ]);
    }

    /// Verifies: REQ-SHELL-145. Technique: partition. Oracle: specification.
    /// fish's `doc_src/cmds/string-length.rst`: `--visible` counts the width
    /// of each line on a terminal -- escape sequences none, a wide character
    /// two, the widest stretch between carriage returns.
    #[test]
    fn visible_length_is_each_line_s_width_on_a_terminal() {
        each_holds(&[
            (
                &["length", "--visible", "\x1b[31mabc\x1b[0m"],
                STATUS_CMD_OK,
                "3\n",
            ),
            (&["length", "-V", "\u{4e2d}"], STATUS_CMD_OK, "2\n"),
            (&["length", "-V", "ab\ncde"], STATUS_CMD_OK, "2\n3\n"),
            (&["length", "-V", "abcd\rxy"], STATUS_CMD_OK, "4\n"),
            (&["length", "-V", ""], STATUS_CMD_ERROR, "0\n"),
            (&["length", "-V", "-q", "\n", "a"], STATUS_CMD_OK, ""),
            (&["length", "-V", "-q", ""], STATUS_CMD_ERROR, ""),
        ]);
    }

    /// Verifies: REQ-SHELL-145. Technique: boundary. Oracle: specification.
    /// A line whose backspaces take back the columns its escape sequence's
    /// characters were counted for is nought columns wide; fish 4.10.0
    /// stopped there ("line has negative width").
    #[test]
    fn a_line_backspacing_over_its_escape_sequence_is_nought_wide() {
        each_holds(&[(
            &["length", "-V", "\x1b[31m\x08\x08\x08\x08"],
            STATUS_CMD_ERROR,
            "0\n",
        )]);
    }
}
