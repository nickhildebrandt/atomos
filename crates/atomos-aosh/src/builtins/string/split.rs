// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/string/split.rs`; its names by atomos's
//! rules, its `unwrap` and casts cut, English only, and its tests by what they
//! show.
//!
//! `string split` and `string split0`: each input split at a separator --
//! `split0`'s a NUL -- from the start or the end, into all its fields or
//! those asked for.

use std::ops::Deref;

use atomos_aosh_wcstringutil::split_about;

use super::{Direction, OptionRefused, StringSubCommand, arguments};
use crate::builtins::prelude::*;
use crate::{error_format, error_text};

/// `string split`'s and `string split0`'s switches and separator.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each is one switch of the subcommand's command line, set by its own option, \
              or which of the two subcommands it is"
)]
pub(super) struct Split<'args> {
    /// `--quiet`: nothing written, the status alone.
    quiet: bool,
    /// `--right`: the side split from, the start by default.
    from: Direction,
    /// `--max`: the splits made at most.
    max: usize,
    /// `--no-empty`: empty fields left out.
    no_empty: bool,
    /// `--fields`: the fields written, every one where empty.
    fields: Fields,
    /// `--allow-empty`: an input that lacks a field asked for still written.
    allow_empty: bool,
    /// Whether it is `split0`, which splits at NUL and takes no separator.
    pub(super) is_split0: bool,
    /// The separator, `split`'s first argument.
    sep: &'args wstr,
}

impl Default for Split<'_> {
    fn default() -> Self {
        Self {
            quiet: false,
            from: Direction::Left,
            max: usize::MAX,
            no_empty: false,
            fields: Fields(Vec::new()),
            allow_empty: false,
            is_split0: false,
            sep: L!("\0"),
        }
    }
}

/// The fields `--fields` asks for, each counted from nought.
struct Fields(Vec<usize>);

// we have a newtype just for the sake of implementing TryFrom
impl Deref for Fields {
    type Target = Vec<usize>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Why a `--fields` value is no list of fields.
enum FieldsMalformed {
    /// Unable to parse as integer
    Number,
    /// One of the ends in a range is either too big or small
    Range,
    /// The field is a valid number but outside of the allowed range
    Field,
}

impl From<crate::wutil::wcstoi::Error> for FieldsMalformed {
    fn from(_: crate::wutil::wcstoi::Error) -> Self {
        FieldsMalformed::Number
    }
}

/// One end of a range of fields, or one field, as written: a number. A
/// piece of a list split at its dashes holds none, so no number read is
/// negative; one that were would be out of range.
fn field_number(text: &wstr) -> Result<usize, FieldsMalformed> {
    usize::try_from(fish_wcstoi(text)?).map_err(|_| FieldsMalformed::Range)
}

/// The fields one item of a `--fields` list names, counted from nought: a
/// field, or a range of them in either order.
fn parse_field(item: &wstr) -> Result<Vec<usize>, FieldsMalformed> {
    let range: Vec<&wstr> = item.split('-').collect();
    let range: Vec<usize> = match range[..] {
        [start, end] => {
            let start = field_number(start)?;
            let end = field_number(end)?;

            if start == 0 || end == 0 {
                return Err(FieldsMalformed::Range);
            }

            if start <= end {
                // we store as 0-indexed, but the range is 1-indexed
                (start - 1..end).collect()
            } else {
                // this is allowed
                (end - 1..start).rev().collect()
            }
        }
        _ => match field_number(item)? {
            0 => return Err(FieldsMalformed::Field),
            number => vec![number - 1],
        },
    };
    Ok(range)
}

impl TryFrom<&wstr> for Fields {
    type Error = FieldsMalformed;

    /// FIELDS is a comma-separated string of field numbers and/or spans.
    /// Each field is one-indexed.
    fn try_from(value: &wstr) -> Result<Self, Self::Error> {
        let mut indices = Vec::new();
        for field in value.split(',').map(parse_field) {
            indices.extend(field?);
        }

        Ok(Self(indices))
    }
}

impl<'args> StringSubCommand<'args> for Split<'args> {
    const LONG_OPTIONS: &'static [WOption<'static>] = &[
        wopt(L!("quiet"), NoArgument, 'q'),
        wopt(L!("right"), NoArgument, 'r'),
        wopt(L!("max"), RequiredArgument, 'm'),
        wopt(L!("no-empty"), NoArgument, 'n'),
        wopt(L!("fields"), RequiredArgument, 'f'),
        wopt(L!("allow-empty"), NoArgument, 'a'),
    ];
    const SHORT_OPTIONS: &'static wstr = L!("qrm:nf:a");

    fn parse_opt(
        &mut self,
        option: char,
        argument: Option<&wstr>,
    ) -> Result<(), OptionRefused<'_>> {
        match (option, argument) {
            ('q', _) => self.quiet = true,
            ('r', _) => self.from = Direction::Right,
            ('m', Some(argument)) => {
                self.max = Self::parse_arg_number(argument)?
                    .try_into()
                    .map_err(|_| error_format!(Error::INVALID_MAX_VALUE, argument))?;
            }
            ('n', _) => self.no_empty = true,
            ('f', Some(argument)) => {
                self.fields = argument.try_into().map_err(|malformed| match malformed {
                    FieldsMalformed::Number => error_format!(Error::NOT_NUMBER, argument),
                    FieldsMalformed::Range => {
                        error_format!("Invalid range value for field '%s'", argument)
                    }
                    FieldsMalformed::Field => {
                        error_format!("Invalid fields value '%s'", argument)
                    }
                })?;
            }
            ('a', _) => self.allow_empty = true,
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
        if self.is_split0 {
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
        args: &[&'args wstr],
    ) -> Result<(), ErrorCode> {
        let cmd = L!("string");
        let subcmd = args[0];
        if self.fields.is_empty() && self.allow_empty {
            error_format!(
                Error::INVALID_OPT_COMBO_WITH_CTX,
                L!("--allow-empty is only valid with --fields")
            )
            .subcmd(cmd, subcmd)
            .finish(streams);
            return Err(STATUS_INVALID_ARGS);
        }

        let sep = self.sep;
        let mut all_splits: Vec<Vec<Cow<'args, wstr>>> = Vec::new();
        let mut split_count = 0usize;
        let mut arg_count = 0usize;

        let inputs = arguments(args, optind, streams).with_split_behaviour(if self.is_split0 {
            SplitBehaviour::Never
        } else {
            SplitBehaviour::Newline
        });
        for InputValue { arg, .. } in inputs {
            let splits: Vec<Cow<'args, wstr>> = match (self.from, arg) {
                (Direction::Right, arg) => {
                    let mut rev = arg.into_owned();
                    rev.as_char_slice_mut().reverse();
                    let sep: WString = sep.chars().rev().collect();
                    split_about(&rev, &sep, self.max, self.no_empty)
                        .into_iter()
                        // If we are from the right, split_about gave us reversed strings, in reversed order!
                        .map(|piece| Cow::Owned(piece.chars().rev().collect::<WString>()))
                        .rev()
                        .collect()
                }
                // we need to special-case the Cow::Borrowed case, since
                // let arg: &'args wstr = &arg;
                // does not compile since `arg` can be dropped at the end of this scope
                // making the reference invalid if it is owned.
                (Direction::Left, Cow::Borrowed(arg)) => {
                    split_about(arg, sep, self.max, self.no_empty)
                        .into_iter()
                        .map(Cow::Borrowed)
                        .collect()
                }
                (Direction::Left, Cow::Owned(arg)) => {
                    split_about(&arg, sep, self.max, self.no_empty)
                        .into_iter()
                        .map(|piece| Cow::Owned(piece.to_owned()))
                        .collect()
                }
            };

            // If we're quiet, we return early if we've found something to split.
            if self.quiet && splits.len() > 1 {
                return Ok(());
            }
            split_count += splits.len();
            arg_count += 1;
            all_splits.push(splits);
        }

        // Quiet, an input split in more than one returned above: nothing
        // was split.
        if self.quiet {
            return Err(STATUS_CMD_ERROR);
        }

        for mut splits in all_splits {
            // split0 ignores a trailing \0, so a\0b\0 is two elements.
            // In contrast to split, where a\nb\n is three - "a", "b" and "".
            //
            // Remove the last element if it is empty.
            if self.is_split0 && splits.last().is_some_and(|last| last.is_empty()) {
                splits.pop();
            }

            let splits = splits;

            if self.fields.is_empty() {
                for split in splits {
                    streams
                        .out
                        .append_with_separation(&split, SeparationType::Explicitly, true);
                }
            } else {
                // Print nothing and return error if any of the supplied
                // fields do not exist, unless `--allow-empty` is used.
                if !self.allow_empty {
                    for field in self.fields.iter() {
                        // we already have checked the start
                        if *field >= splits.len() {
                            return Err(STATUS_CMD_ERROR);
                        }
                    }
                }
                for field in self.fields.iter() {
                    if let Some(value) = splits.get(*field) {
                        streams
                            .out
                            .append_with_separation(value, SeparationType::Explicitly, true);
                    }
                }
            }
        }

        // We split something if we have more split values than args.
        if split_count > arg_count {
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

    /// Verifies: REQ-SHELL-158. Technique: partition, boundary. Oracle: specification.
    /// fish's `doc_src/cmds/string-split.rst` and `tests/checks/string.fish`:
    /// each input split at the separator, at most `--max` times, from the
    /// end with `--right`, empty fields left out with `--no-empty`; an
    /// empty separator splits between characters; status 0 where one was
    /// split.
    #[test]
    fn split_cuts_each_input_at_its_separator() {
        each_holds(&[
            (&["split"], STATUS_INVALID_ARGS, ""),
            (&["split", ":"], STATUS_CMD_ERROR, ""),
            (
                &["split", ".", "www.ch.ic.ac.uk"],
                STATUS_CMD_OK,
                "www\nch\nic\nac\nuk\n",
            ),
            (&["split", "..", "...."], STATUS_CMD_OK, "\n\n\n"),
            (&["split", "-m", "x", "..", "...."], STATUS_INVALID_ARGS, ""),
            (&["split", "-m1", "..", "...."], STATUS_CMD_OK, "\n..\n"),
            (
                &["split", "-m0", "/", "/usr/local/bin/fish"],
                STATUS_CMD_ERROR,
                "/usr/local/bin/fish\n",
            ),
            (
                &["split", "-m2", ":", "a:b:c:d", "e:f:g:h"],
                STATUS_CMD_OK,
                "a\nb\nc:d\ne\nf\ng:h\n",
            ),
            (
                &["split", "-m1", "-r", "/", "/usr/local/bin/fish"],
                STATUS_CMD_OK,
                "/usr/local/bin\nfish\n",
            ),
            (
                &["split", "-r", ".", "www.ch.ic.ac.uk"],
                STATUS_CMD_OK,
                "www\nch\nic\nac\nuk\n",
            ),
            (
                &["split", "--", "--", "a--b---c----d"],
                STATUS_CMD_OK,
                "a\nb\n-c\n\nd\n",
            ),
            (&["split", "-r", "..", "...."], STATUS_CMD_OK, "\n\n\n"),
            (
                &["split", "-r", "--", "--", "a--b---c----d"],
                STATUS_CMD_OK,
                "a\nb-\nc\n\nd\n",
            ),
            (&["split", "", ""], STATUS_CMD_ERROR, "\n"),
            (&["split", "", "a"], STATUS_CMD_ERROR, "a\n"),
            (&["split", "", "ab"], STATUS_CMD_OK, "a\nb\n"),
            (&["split", "", "abc"], STATUS_CMD_OK, "a\nb\nc\n"),
            (&["split", "-m1", "", "abc"], STATUS_CMD_OK, "a\nbc\n"),
            (&["split", "-r", "", ""], STATUS_CMD_ERROR, "\n"),
            (&["split", "-r", "", "a"], STATUS_CMD_ERROR, "a\n"),
            (&["split", "-r", "", "ab"], STATUS_CMD_OK, "a\nb\n"),
            (&["split", "-r", "", "abc"], STATUS_CMD_OK, "a\nb\nc\n"),
            (&["split", "-r", "-m1", "", "abc"], STATUS_CMD_OK, "ab\nc\n"),
            (
                &["split", "--max", "1", "--right", "12", "AB12CD"],
                STATUS_CMD_OK,
                "AB\nCD\n",
            ),
            (&["split", "-n", ",", "a,,b,"], STATUS_CMD_OK, "a\nb\n"),
            (&["split", "-q"], STATUS_INVALID_ARGS, ""),
            (&["split", "-q", ":"], STATUS_CMD_ERROR, ""),
            (&["split", "-q", "x", "axbxc"], STATUS_CMD_OK, ""),
            (&["split", "-q", "x", "abc"], STATUS_CMD_ERROR, ""),
        ]);
        assert_eq!(
            string_with(&["split"]).error,
            "string split: missing argument\n"
        );
    }

    /// Verifies: REQ-SHELL-158. Technique: partition. Oracle: specification.
    /// fish's `doc_src/cmds/string-split.rst` and `tests/checks/string.fish`:
    /// `--fields` writes the fields named, ranges in either order, nothing
    /// and status 1 where an input lacks one unless `--allow-empty`.
    #[test]
    fn split_writes_the_fields_asked_for() {
        each_holds(&[
            (&["split", "--fields=2", "", "abc"], STATUS_CMD_OK, "b\n"),
            (
                &["split", "--fields=3,2", "", "abc"],
                STATUS_CMD_OK,
                "c\nb\n",
            ),
            (&["split", "--fields=2,9", "", "abc"], STATUS_CMD_ERROR, ""),
            (
                &["split", "--fields=1-3,5,9-7", "", "123456789"],
                STATUS_CMD_OK,
                "1\n2\n3\n5\n9\n8\n7\n",
            ),
            (
                &["split", "-f1", " ", "a b", "c d"],
                STATUS_CMD_OK,
                "a\nc\n",
            ),
            (
                &["split", "--allow-empty", "--fields=2,9", "", "abc"],
                STATUS_CMD_OK,
                "b\n",
            ),
        ]);
    }

    /// Verifies: REQ-SHELL-158. Technique: syntax. Oracle: specification.
    /// fish's `tests/checks/string.fish`: a `--fields` list that is no list
    /// of numbers of one or more, a range with an end of nought, a
    /// negative maximum and `--allow-empty` without `--fields` are refused.
    #[test]
    fn split_refuses_fields_and_switches_it_cannot_use() {
        for (arguments, error) in [
            (
                &["split", "--fields=2-3-,9", "", "a"][..],
                "string split: 2-3-,9: invalid integer\n",
            ),
            (
                &["split", "--fields=1--2", "", "b"],
                "string split: 1--2: invalid integer\n",
            ),
            (
                &["split", "--fields=0", "", "c"],
                "string split: Invalid fields value '0'\n",
            ),
            (
                &["split", "--fields=1-0", "", "d"],
                "string split: Invalid range value for field '1-0'\n",
            ),
            (
                &["split", "--fields=0-1", "", "e"],
                "string split: Invalid range value for field '0-1'\n",
            ),
            (
                &["split", "--fields=-1", "", "f"],
                "string split: -1: invalid integer\n",
            ),
            (
                &["split", "--fields=1a", "", "g"],
                "string split: 1a: invalid integer\n",
            ),
            (
                &["split", "--fields=a", "", "h"],
                "string split: a: invalid integer\n",
            ),
            (
                &["split", "--fields=1-a", "", "h"],
                "string split: 1-a: invalid integer\n",
            ),
            (
                &["split", "--max=-1", "--right", "12", "AB12CD"],
                "string split: Invalid max value '-1'\n",
            ),
            (
                &["split", "--allow-empty", "", "abc"],
                "string split: invalid option combination, --allow-empty is only valid with --fields\n",
            ),
        ] {
            let answer = string_with(arguments);
            assert_eq!(
                (answer.status, answer.error.as_str()),
                (STATUS_INVALID_ARGS, error)
            );
        }
    }

    /// Verifies: REQ-SHELL-158. Technique: partition. Oracle: specification.
    /// fish's `doc_src/cmds/string-split0.rst` and `tests/checks/string.fish`:
    /// `split0` splits standard input at NUL, a trailing NUL ending the last
    /// field rather than adding an empty one.
    #[test]
    fn split0_cuts_standard_input_at_nul() {
        let answer = script("printf 'a\\0b\\0' | string split0", None);
        assert_eq!(
            (answer.status, answer.output.as_str()),
            (STATUS_CMD_OK, "a\nb\n")
        );
        let whole = script("printf 'abc' | string split0", None);
        assert_eq!(
            (whole.status, whole.output.as_str()),
            (STATUS_CMD_ERROR, "abc\n")
        );
        let lines = script("printf 'a\\nb\\n' | string split ''", None);
        assert_eq!(
            (lines.status, lines.output.as_str()),
            (STATUS_CMD_ERROR, "a\nb\n")
        );
        let reversed = script("printf 'ab\\n' | string split -r ''", None);
        assert_eq!(
            (reversed.status, reversed.output.as_str()),
            (STATUS_CMD_OK, "a\nb\n")
        );
    }
}
