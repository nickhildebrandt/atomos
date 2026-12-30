// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/string/trim.rs`; its names by atomos's
//! rules, its `unwrap` cut, its items documented and its tests by what they
//! show.
//!
//! `string trim`: the given characters, white space by default, taken from
//! the start and the end of each input.

use super::{OptionRefused, StringSubCommand, arguments};
use crate::builtins::prelude::*;

/// `string trim`'s switches and the characters it trims.
pub(super) struct Trim<'args> {
    /// `--chars`: the characters trimmed.
    characters: &'args wstr,
    /// `--left`: trimmed at the start.
    left: bool,
    /// `--right`: trimmed at the end.
    right: bool,
    /// `--quiet`: nothing written, the status alone.
    quiet: bool,
}

impl Default for Trim<'_> {
    fn default() -> Self {
        Self {
            // from " \f\n\r\t\v"
            characters: L!(" \x0C\n\r\x09\x0B"),
            left: false,
            right: false,
            quiet: false,
        }
    }
}

impl<'args> StringSubCommand<'args> for Trim<'args> {
    const LONG_OPTIONS: &'static [WOption<'static>] = &[
        wopt(L!("chars"), RequiredArgument, 'c'),
        wopt(L!("left"), NoArgument, 'l'),
        wopt(L!("right"), NoArgument, 'r'),
        wopt(L!("quiet"), NoArgument, 'q'),
    ];
    const SHORT_OPTIONS: &'static wstr = L!("c:lrq");

    fn parse_opt(
        &mut self,
        option: char,
        argument: Option<&'args wstr>,
    ) -> Result<(), OptionRefused<'_>> {
        match (option, argument) {
            ('c', Some(argument)) => self.characters = argument,
            ('l', _) => self.left = true,
            ('r', _) => self.right = true,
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
        // If neither left or right is specified, we do both.
        if !self.left && !self.right {
            self.left = true;
            self.right = true;
        }

        let mut trimmed = 0;

        let to_trim_end = |text: &wstr| -> usize {
            text.chars()
                .rev()
                .take_while(|&c| self.characters.contains(c))
                .count()
        };

        let to_trim_start = |text: &wstr| -> usize {
            text.chars()
                .take_while(|&c| self.characters.contains(c))
                .count()
        };

        for InputValue { arg, want_newline } in arguments(args, optind, streams) {
            let trim_start = if self.left { to_trim_start(&arg) } else { 0 };
            // collision is only an issue if the whole string is getting trimmed
            let trim_end = if self.right && trim_start != arg.len() {
                to_trim_end(&arg)
            } else {
                0
            };

            trimmed += trim_start + trim_end;
            if !self.quiet {
                streams.out.append(&arg[trim_start..arg.len() - trim_end]);
                if want_newline {
                    streams.out.append('\n');
                }
            } else if trimmed > 0 {
                return Ok(());
            }
        }

        if trimmed > 0 {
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
    use crate::builtins::string::tests::each_holds;

    /// Verifies: REQ-SHELL-162. Technique: partition. Oracle: specification.
    /// fish's `doc_src/cmds/string-trim.rst`: white space, or the `--chars`
    /// given, trimmed from both ends, or from `--left` or `--right` alone;
    /// status 0 where something was trimmed.
    #[test]
    fn trim_takes_the_characters_from_the_ends_asked() {
        each_holds(&[
            (&["trim"], STATUS_CMD_ERROR, ""),
            (&["trim", ""], STATUS_CMD_ERROR, "\n"),
            (&["trim", " "], STATUS_CMD_OK, "\n"),
            (&["trim", "  \x0C\n\r\t"], STATUS_CMD_OK, "\n"),
            (&["trim", " a"], STATUS_CMD_OK, "a\n"),
            (&["trim", "a "], STATUS_CMD_OK, "a\n"),
            (&["trim", " a "], STATUS_CMD_OK, "a\n"),
            (&["trim", "-l", " a"], STATUS_CMD_OK, "a\n"),
            (&["trim", "-l", "a "], STATUS_CMD_ERROR, "a \n"),
            (&["trim", "-l", " a "], STATUS_CMD_OK, "a \n"),
            (&["trim", "-r", " a"], STATUS_CMD_ERROR, " a\n"),
            (&["trim", "-r", "a "], STATUS_CMD_OK, "a\n"),
            (&["trim", "-r", " a "], STATUS_CMD_OK, " a\n"),
            (&["trim", "-c", ".", " a"], STATUS_CMD_ERROR, " a\n"),
            (&["trim", "-c", ".", "a "], STATUS_CMD_ERROR, "a \n"),
            (&["trim", "-c", ".", " a "], STATUS_CMD_ERROR, " a \n"),
            (&["trim", "-c", ".", ".a"], STATUS_CMD_OK, "a\n"),
            (&["trim", "-c", ".", "a."], STATUS_CMD_OK, "a\n"),
            (&["trim", "-c", ".", ".a."], STATUS_CMD_OK, "a\n"),
            (&["trim", "-c", "\\/", "/a\\"], STATUS_CMD_OK, "a\n"),
            (&["trim", "-c", "\\/", "a/"], STATUS_CMD_OK, "a\n"),
            (&["trim", "-c", "\\/", "\\a/"], STATUS_CMD_OK, "a\n"),
            (&["trim", "-c", "", ".a."], STATUS_CMD_ERROR, ".a.\n"),
            (&["trim", "-q", "a", " b"], STATUS_CMD_OK, ""),
            (&["trim", "-q", "a"], STATUS_CMD_ERROR, ""),
        ]);
    }

    /// Verifies: REQ-SHELL-162. Technique: partition. Oracle: specification.
    /// fish's `doc_src/cmds/string.rst`: a last line of standard input without
    /// its newline is written without one.
    #[test]
    fn trim_keeps_a_missing_final_newline_of_standard_input() {
        let answer = script("printf ' a \\n b' | string trim", None);
        assert_eq!(
            (answer.status, answer.output.as_str()),
            (STATUS_CMD_OK, "a\nb")
        );
    }
}
