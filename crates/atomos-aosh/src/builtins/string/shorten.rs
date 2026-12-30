// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/string/shorten.rs`; its names by
//! atomos's rules, its `unwrap` cut, its cutting split into functions, its
//! items documented and tests added.
//!
//! `string shorten`: each line cut to a visible width -- the narrowest
//! input's or one given -- an ellipsis marking the cut, from the end or
//! with `--left` from the start.

use atomos_aosh_wcstringutil::fish_wcwidth_visible;
use atomos_aosh_widestring::{ELLIPSIS_CHAR, decoded_width};

use super::{Direction, OptionRefused, StringSubCommand, arguments, width_without_escapes};
use crate::builtins::prelude::*;
use crate::error_format;
use crate::screen::escape_code_length;

/// `string shorten`'s switches and ellipsis.
pub(super) struct Shorten<'args> {
    /// `--char`: what marks a cut.
    ellipsis: &'args wstr,
    /// The width of that mark on a terminal.
    ellipsis_width: usize,
    /// `--max`: the width cut to, the narrowest input's by default.
    max: Option<usize>,
    /// `--no-newline`: only the first line (with `--left` the last) of each
    /// input taken.
    no_newline: bool,
    /// `--quiet`: nothing written, the status alone.
    quiet: bool,
    /// `--left`: the side cut from, the end by default.
    from: Direction,
}

/// The character to use where the text has been truncated, in a [`wstr`].
const ELLIPSIS_WSTR: &wstr = wstr::from_char_slice(&[ELLIPSIS_CHAR]);

impl Default for Shorten<'_> {
    fn default() -> Self {
        Self {
            ellipsis: ELLIPSIS_WSTR,
            ellipsis_width: decoded_width(ELLIPSIS_WSTR),
            max: None,
            no_newline: false,
            quiet: false,
            from: Direction::Right,
        }
    }
}

/// One line as `string shorten` writes it.
enum Shortened {
    /// It fits and is written as it is.
    Kept(WString),
    /// It was cut, its ellipsis in its place.
    Cut(WString),
}

/// The length of the escape sequences that start at `pos` of `line`, one
/// after the other.
fn escapes_at(line: &wstr, pos: usize) -> usize {
    let mut total = 0usize;
    while line.char_at(pos + total) == '\x1B' {
        let Some(len) = escape_code_length(line.slice_from(pos + total)) else {
            break;
        };
        total += len;
    }
    total
}

/// Where the longest end of `line` that fits `max` columns starts: the
/// whole line where it fits, else the end that fits beside an ellipsis of
/// `ellipsis_width` columns.
fn kept_from_end(line: &wstr, max: usize, ellipsis_width: usize) -> usize {
    // Our strategy for keeping from the end.
    // This is rather unoptimized - actually going *backwards* from the end
    // is extremely tricky because we would have to subtract escapes again.
    // Also we need to avoid hacking combiners into bits.
    // This should work for most cases considering the combiners typically have width 0.
    let mut pos = 0usize;
    while pos < line.len() {
        let width = width_without_escapes(line, pos);
        // If we're at the beginning and it fits, we sits.
        //
        // Otherwise we require it to fit the ellipsis
        if (width <= max && pos == 0) || (width + ellipsis_width <= max) {
            break;
        }

        pos += escapes_at(line, pos).max(1);
    }
    pos
}

/// Where the longest start of `line` that fits `max` columns ends: the
/// whole line where it fits, else the start that fits beside an ellipsis
/// of `ellipsis_width` columns.
fn kept_from_start(line: &wstr, max: usize, ellipsis_width: usize) -> usize {
    // Going from the left.
    // This is somewhat easier.
    let mut pos = 0usize;
    let mut taken = 0usize;
    while taken <= max && pos < line.len() {
        pos += escapes_at(line, pos);
        if pos >= line.len() {
            break;
        }
        let width = fish_wcwidth_visible(line.char_at(pos));
        if width <= 0 || taken + width.unsigned_abs() + ellipsis_width <= max {
            // If it still fits, even if it is the last, we add it.
            taken = taken.saturating_add_signed(width);
            pos += 1;
        } else {
            // We're at the limit, so see if the entire string fits.
            let mut whole = taken + width.unsigned_abs();
            let mut whole_pos = pos + 1;
            while whole_pos < line.len() {
                whole_pos += escapes_at(line, whole_pos);
                if whole_pos >= line.len() {
                    break;
                }
                whole = whole.saturating_add_signed(fish_wcwidth_visible(line.char_at(whole_pos)));
                whole_pos += 1;
            }

            if whole <= max {
                // We're at the end and everything fits,
                // no ellipsis.
                pos = whole_pos;
            }
            break;
        }
    }
    pos
}

impl Shorten<'_> {
    /// `line` cut to `max` columns from the side asked, `ellipsis` marking
    /// the cut.
    fn shortened(
        &self,
        line: WString,
        max: usize,
        ellipsis: &wstr,
        ellipsis_width: usize,
    ) -> Shortened {
        match self.from {
            Direction::Left => {
                let pos = kept_from_end(&line, max, ellipsis_width);
                if pos == 0 {
                    Shortened::Kept(line)
                } else {
                    let mut cut = WString::with_capacity(ellipsis.len() + line.len() - pos);
                    cut.push_utfstr(ellipsis);
                    cut.push_utfstr(line.slice_from(pos));
                    Shortened::Cut(cut)
                }
            }
            Direction::Right => {
                let pos = kept_from_start(&line, max, ellipsis_width);
                if pos == line.len() {
                    Shortened::Kept(line)
                } else {
                    let mut cut = line;
                    cut.truncate(pos);
                    cut.push_utfstr(ellipsis);
                    Shortened::Cut(cut)
                }
            }
        }
    }
}

impl<'args> StringSubCommand<'args> for Shorten<'args> {
    const LONG_OPTIONS: &'static [WOption<'static>] = &[
        // Support both spellings: docs use --char, older fish accepted --chars.
        wopt(L!("char"), RequiredArgument, 'c'),
        wopt(L!("chars"), RequiredArgument, 'c'),
        wopt(L!("max"), RequiredArgument, 'm'),
        wopt(L!("no-newline"), NoArgument, 'N'),
        wopt(L!("left"), NoArgument, 'l'),
        wopt(L!("quiet"), NoArgument, 'q'),
    ];
    const SHORT_OPTIONS: &'static wstr = L!("c:m:Nlq");

    fn parse_opt(
        &mut self,
        option: char,
        argument: Option<&'args wstr>,
    ) -> Result<(), OptionRefused<'_>> {
        match (option, argument) {
            ('c', Some(argument)) => {
                self.ellipsis = argument;
                self.ellipsis_width = width_without_escapes(self.ellipsis, 0);
            }
            ('m', Some(argument)) => {
                self.max = Some(
                    Self::parse_arg_number(argument)?
                        .try_into()
                        .map_err(|_| error_format!(Error::INVALID_MAX_VALUE, argument))?,
                );
            }
            ('N', _) => self.no_newline = true,
            ('l', _) => self.from = Direction::Left,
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
        let mut min_width = usize::MAX;
        let mut inputs = Vec::new();

        let iter = arguments(args, optind, streams);

        if self.max == Some(0) {
            // Special case: Max of 0 means no shortening.
            // This makes this more reusable, so you don't need special-cases like
            //
            // if test $shorten -gt 0
            //     string shorten -m $shorten whatever
            // else
            //     echo whatever
            // end
            for InputValue { arg, .. } in iter {
                streams.out.appendln(&arg);
            }
            return Ok(());
        }

        let mut note = |line: WString| {
            let width = width_without_escapes(&line, 0);
            if width > 0 && width < min_width {
                min_width = width;
            }
            inputs.push(line);
        };
        for InputValue { arg, .. } in iter {
            // Visible width only makes sense line-wise.
            // So either we have no-newlines (which means we shorten on the first newline),
            // or we handle the lines separately.
            let mut lines = arg.split('\n');
            if self.no_newline {
                // A split gives at least one piece, the whole where it has
                // no newline.
                let mut line = match self.from {
                    Direction::Right => lines.next(),
                    Direction::Left => lines.last(),
                }
                .unwrap_or(L!(""))
                .to_owned();
                line.push_utfstr(&self.ellipsis);
                note(line);
            } else {
                for line in lines {
                    note(line.into());
                }
            }
        }

        let max: usize = self.max.unwrap_or(min_width);

        let (ellipsis, ellipsis_width) = if self.ellipsis_width > max {
            // If we can't even print our ellipsis, we substitute nothing,
            // truncating instead.
            (L!(""), 0)
        } else {
            (self.ellipsis, self.ellipsis_width)
        };

        // We could also error out here if the width of our ellipsis is larger
        // than the target width.
        // That seems excessive - specifically because the ellipsis on LANG=C
        // is "..." (width 3!).
        let mut cut_count = 0usize;
        for line in inputs {
            match self.shortened(line, max, ellipsis, ellipsis_width) {
                Shortened::Cut(_) if self.quiet => return Ok(()),
                Shortened::Kept(_) if self.quiet => {}
                Shortened::Kept(line) => {
                    streams.out.appendln(&line);
                }
                Shortened::Cut(line) => {
                    cut_count += 1;
                    streams.out.appendln(&line);
                }
            }
        }

        // Return true if we have shortened something and false otherwise.
        if cut_count > 0 {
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

    /// Verifies: REQ-SHELL-156. Technique: partition, boundary. Oracle: specification.
    /// fish's `doc_src/cmds/string-shorten.rst` and `tests/checks/string.fish`:
    /// each line cut to `--max` columns, or the narrowest input's, an
    /// ellipsis marking the cut; an ellipsis wider than the width is left
    /// out; `-m0` cuts nothing; status 0 where something was cut.
    #[test]
    fn shorten_cuts_each_line_to_its_width_from_the_end() {
        each_holds(&[
            (&["shorten", "-m", "3", "foo"], STATUS_CMD_ERROR, "foo\n"),
            (&["shorten", "-m", "2", "foo"], STATUS_CMD_OK, "f\u{2026}\n"),
            (
                &["shorten", "-m", "5", "foobar"],
                STATUS_CMD_OK,
                "foob\u{2026}\n",
            ),
            (&["shorten", "-m", "2", "-q", "12"], STATUS_CMD_ERROR, ""),
            (&["shorten", "-lm", "2", "-q", "12"], STATUS_CMD_ERROR, ""),
            (
                &["shorten", "-m", "2", "-q", "12", "123"],
                STATUS_CMD_OK,
                "",
            ),
            (
                &["shorten", "-m", "5", "--char", "........", "foobar"],
                STATUS_CMD_OK,
                "fooba\n",
            ),
            (
                &["shorten", "--max", "4", "-c", "///", "foobar"],
                STATUS_CMD_OK,
                "f///\n",
            ),
            (
                &["shorten", "--max", "2", "--char", "", "foo"],
                STATUS_CMD_OK,
                "fo\n",
            ),
            (
                &["shorten", "foo", "foobar"],
                STATUS_CMD_OK,
                "foo\nfo\u{2026}\n",
            ),
            (
                &["shorten", "-c", "\x07\x07XX", "foo", "foobar"],
                STATUS_CMD_OK,
                "foo\nf\x07\x07XX\n",
            ),
            (
                &["shorten", "-m4", "foobar\nbananarama"],
                STATUS_CMD_OK,
                "foo\u{2026}\nban\u{2026}\n",
            ),
            (
                &["shorten", "-m0", "foo", "bar", "asodjsaoidj"],
                STATUS_CMD_OK,
                "foo\nbar\nasodjsaoidj\n",
            ),
            (
                &["shorten", "-m", "3", "ab\u{4e2d}", "a\u{4e2d}"],
                STATUS_CMD_OK,
                "ab\u{2026}\na\u{4e2d}\n",
            ),
            (
                &["shorten", "-m", "4", "\x1b[31mabcdef"],
                STATUS_CMD_OK,
                "\x1b[31mabc\u{2026}\n",
            ),
            (
                &["shorten", "-m", "3", "ab\x08\x08cdef"],
                STATUS_CMD_OK,
                "ab\x08\x08cd\u{2026}\n",
            ),
            (
                &["shorten", "-m", "3", "abc\x1b[0m"],
                STATUS_CMD_ERROR,
                "abc\x1b[0m\n",
            ),
            (
                &["shorten", "-m", "3", "a\x1bbcd"],
                STATUS_CMD_OK,
                "a\x1bb\u{2026}\n",
            ),
            (
                &["shorten", "-m", "3", "ab\x1b[0m", "abcdef"],
                STATUS_CMD_OK,
                "ab\x1b[0m\nab\u{2026}\n",
            ),
        ]);
    }

    /// Verifies: REQ-SHELL-156. Technique: partition. Oracle: specification.
    /// fish's `doc_src/cmds/string-shorten.rst` and `tests/checks/string.fish`:
    /// `--left` keeps the longest end that fits, its ellipsis before it.
    #[test]
    fn shorten_from_the_left_keeps_the_end_of_each_line() {
        each_holds(&[
            (
                &["shorten", "-l", "-m", "5", "foobar"],
                STATUS_CMD_OK,
                "\u{2026}obar\n",
            ),
            (
                &["shorten", "--left", "-m", "3", "foo"],
                STATUS_CMD_ERROR,
                "foo\n",
            ),
            (
                &["shorten", "-l", "-m", "3", "-c", "", "foobar"],
                STATUS_CMD_OK,
                "bar\n",
            ),
            (
                &["shorten", "-l", "-m", "1", "ab"],
                STATUS_CMD_OK,
                "\u{2026}\n",
            ),
            (
                &["shorten", "-l", "-m", "4", "ab\x1b[31mcdef"],
                STATUS_CMD_OK,
                "\u{2026}def\n",
            ),
            (
                &["shorten", "-l", "-q", "-m", "2", "abc"],
                STATUS_CMD_OK,
                "",
            ),
        ]);
    }

    /// Verifies: REQ-SHELL-156. Technique: partition. Oracle: specification.
    /// fish's `doc_src/cmds/string-shorten.rst`: with `--no-newline` only the
    /// first line, or with `--left` the last, of each input is taken, its
    /// ellipsis after it.
    #[test]
    fn shorten_without_newlines_takes_one_line_of_each_input() {
        each_holds(&[
            (
                &["shorten", "-N", "-cx", "bar\nfooo"],
                STATUS_CMD_ERROR,
                "barx\n",
            ),
            (
                &["shorten", "-N", "-l", "-cx", "-m", "3", "bar\nfooo"],
                STATUS_CMD_OK,
                "xox\n",
            ),
        ]);
    }

    /// Verifies: REQ-SHELL-156. Technique: partition. Oracle: specification.
    /// fish's `tests/checks/string.fish`: from standard input each line is an
    /// input, an empty first line written as it is, the others cut to the
    /// narrowest's width; a negative maximum is refused.
    #[test]
    fn shorten_reads_standard_input_line_by_line() {
        let answer = script(
            "printf '\\n1. line\\n2. another line\\n3. third line' | string shorten",
            None,
        );
        assert_eq!(
            (answer.status, answer.output.as_str()),
            (STATUS_CMD_OK, "\n1. line\n2. ano\u{2026}\n3. thi\u{2026}\n")
        );
        let left = script(
            "printf '\\n1. line\\n2. another line\\n3. third line' | string shorten --left",
            None,
        );
        assert_eq!(left.output, "\n1. line\n\u{2026}r line\n\u{2026}d line\n");
        let refused = string_with(&["shorten", "--max=-1", "--char", "", "foo"]);
        assert_eq!(
            (refused.status, refused.error.as_str()),
            (
                STATUS_INVALID_ARGS,
                "string shorten: Invalid max value '-1'\n"
            )
        );
    }
}
