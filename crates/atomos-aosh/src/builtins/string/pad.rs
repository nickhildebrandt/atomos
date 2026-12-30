// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/string/pad.rs`; its names by atomos's
//! rules, its `unwrap` cut, its items documented and tests added.
//!
//! `string pad`: each input padded to the widest input's width, or a width
//! given, on the left, the right or both sides.

use atomos_aosh_fallback::fish_wcwidth;

use super::{Direction, OptionRefused, StringSubCommand, arguments, width_without_escapes};
use crate::builtins::prelude::*;
use crate::error_format;
use crate::key::char_to_symbol;

/// `string pad`'s switches.
pub(super) struct Pad {
    /// `--char`: the character padded with.
    character: char,
    /// The width of that character on a terminal.
    character_width: usize,
    /// `--right`: the side padded, the left by default.
    from: Direction,
    /// `--center`: padded on both sides.
    centre: bool,
    /// `--width`: the width at least reached.
    width: usize,
}

impl Default for Pad {
    fn default() -> Self {
        Self {
            character: ' ',
            character_width: 1,
            from: Direction::Left,
            centre: false,
            width: 0,
        }
    }
}

impl StringSubCommand<'_> for Pad {
    const LONG_OPTIONS: &'static [WOption<'static>] = &[
        // Support both spellings: docs use --char, older fish accepted --chars.
        wopt(L!("char"), RequiredArgument, 'c'),
        wopt(L!("chars"), RequiredArgument, 'c'),
        wopt(L!("right"), NoArgument, 'r'),
        wopt(L!("center"), NoArgument, 'C'),
        wopt(L!("width"), RequiredArgument, 'w'),
    ];
    const SHORT_OPTIONS: &'static wstr = L!("c:rCw:");

    fn parse_opt(
        &mut self,
        option: char,
        argument: Option<&wstr>,
    ) -> Result<(), OptionRefused<'_>> {
        match (option, argument) {
            ('c', Some(argument)) => {
                let [character] = argument.as_char_slice() else {
                    return Err(
                        error_format!("Padding should be a character '%s'", argument).into(),
                    );
                };
                self.character_width = match fish_wcwidth(*character) {
                    None | Some(0) => {
                        return Err(error_format!(
                            "Invalid padding character of width zero '%s'",
                            char_to_symbol(*character, false)
                        )
                        .into());
                    }
                    Some(width) => width,
                };
                self.character = *character;
            }
            ('r', _) => self.from = Direction::Right,
            ('w', Some(argument)) => {
                self.width = Self::parse_arg_number(argument)?
                    .try_into()
                    .map_err(|_| error_format!("Invalid width value '%s'", argument))?;
            }
            ('C', _) => self.centre = true,
            _ => return Err(OptionRefused::UnknownOption),
        }
        Ok(())
    }

    fn handle<'args>(
        &mut self,
        _parser: &mut Parser,
        streams: &mut IoStreams,
        optind: &mut usize,
        args: &[&'args wstr],
    ) -> Result<(), ErrorCode> {
        let mut max_width = 0usize;
        let mut inputs: Vec<(Cow<'args, wstr>, usize)> = Vec::new();
        let mut print_trailing_newline = true;

        for InputValue { arg, want_newline } in arguments(args, optind, streams) {
            let width = width_without_escapes(&arg, 0);
            max_width = max_width.max(width);
            inputs.push((arg, width));
            print_trailing_newline = want_newline;
        }

        let pad_width = max_width.max(self.width);

        for (input, width) in inputs {
            let total_pad = pad_width - width;
            let (left_pad, right_pad) = match (self.from, self.centre) {
                (Direction::Left, false) => (total_pad, 0),
                (Direction::Right, false) => (0, total_pad),
                (Direction::Left, true) => (total_pad - total_pad / 2, total_pad / 2),
                (Direction::Right, true) => (total_pad / 2, total_pad - total_pad / 2),
            };

            let characters = |w| std::iter::repeat_n(self.character, w / self.character_width);
            let spaces = |w| std::iter::repeat_n(' ', w % self.character_width);
            let mut padded: WString = characters(left_pad)
                .chain(spaces(left_pad))
                .chain(input.chars())
                .chain(spaces(right_pad))
                .chain(characters(right_pad))
                .collect();
            if print_trailing_newline {
                padded.push('\n');
            }

            streams.out.append(&padded);
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::builtins::prelude::*;
    use crate::builtins::shared::tests::script;
    use crate::builtins::string::tests::{each_holds, string_with};

    /// Verifies: REQ-SHELL-149. Technique: partition. Oracle: specification.
    /// fish's `doc_src/cmds/string-pad.rst` and `tests/checks/string.fish`: each
    /// input padded to the widest one's width, or to `--width`, on the left,
    /// with `--right` on the right, with `--center` on both sides (the odd
    /// column on the left, or with `--right` on the right).
    #[test]
    fn pad_fills_each_input_to_one_width() {
        each_holds(&[
            (&["pad"], STATUS_CMD_OK, ""),
            (&["pad", "a", "bbb"], STATUS_CMD_OK, "  a\nbbb\n"),
            (&["pad", "-r", "a", "bbb"], STATUS_CMD_OK, "a  \nbbb\n"),
            (
                &["pad", "-w", "4", "-c", "-", "ab"],
                STATUS_CMD_OK,
                "--ab\n",
            ),
            (&["pad", "--width", "2", "abc"], STATUS_CMD_OK, "abc\n"),
            (&["pad", "-C", "-w", "5", "ab"], STATUS_CMD_OK, "  ab \n"),
            (
                &["pad", "-C", "-r", "-w", "5", "ab"],
                STATUS_CMD_OK,
                " ab  \n",
            ),
            (
                &["pad", "--chars", "\u{4e2d}", "-w", "5", "a"],
                STATUS_CMD_OK,
                "\u{4e2d}\u{4e2d}a\n",
            ),
            (
                &["pad", "-c", "\u{4e2d}", "-w", "4", "a"],
                STATUS_CMD_OK,
                "\u{4e2d} a\n",
            ),
            (
                &["pad", "-c", "\u{4e2d}", "-r", "-w", "4", "a"],
                STATUS_CMD_OK,
                "a \u{4e2d}\n",
            ),
        ]);
    }

    /// Verifies: REQ-SHELL-149. Technique: partition. Oracle: specification.
    /// fish's `tests/checks/string.fish`: a padding of more than one character,
    /// of a character of no width, and a negative or no width are refused
    /// with status 2.
    #[test]
    fn pad_refuses_a_padding_or_width_it_cannot_use() {
        for (arguments, error) in [
            (
                &["pad", "-c", "ab", "x"][..],
                "string pad: Padding should be a character 'ab'\n",
            ),
            (
                &["pad", "-c", "\x07", "x"],
                "string pad: Invalid padding character of width zero '\\x07'\n",
            ),
            (
                &["pad", "-c", "\u{200b}", "x"],
                "string pad: Invalid padding character of width zero '\\u200B'\n",
            ),
            (
                &["pad", "-w", "-1", "x"],
                "string pad: Invalid width value '-1'\n",
            ),
            (&["pad", "-w", "x", "x"], "string pad: x: invalid integer\n"),
        ] {
            let answer = string_with(arguments);
            assert_eq!(
                (answer.status, answer.error.as_str()),
                (STATUS_INVALID_ARGS, error)
            );
        }
    }

    /// Verifies: REQ-SHELL-149. Technique: partition. Oracle: specification.
    /// fish's `doc_src/cmds/string.rst`: a last line of standard input without
    /// its newline is padded and written without one.
    #[test]
    fn pad_keeps_a_missing_final_newline_of_standard_input() {
        let answer = script("printf 'a\\nbb' | string pad", None);
        assert_eq!(
            (answer.status, answer.output.as_str()),
            (STATUS_CMD_OK, " abb")
        );
    }
}
