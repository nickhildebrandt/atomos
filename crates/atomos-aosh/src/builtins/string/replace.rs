// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/string/replace.rs`; its names by
//! atomos's rules, its `expect` and cast cut, its items documented and its
//! tests split by concern.
//!
//! `string replace`: the matches of a pattern in each input -- a literal
//! text, or with `--regex` a regular expression -- replaced.

use std::num::NonZeroUsize;

use atomos_aosh_feature_flags::{FeatureFlag, feature_test};
use atomos_aosh_pcre2::utf32::{Regex, RegexBuilder};

use super::{OptionRefused, PatternRefused, StringSubCommand, arguments};
use crate::builtins::prelude::*;
use crate::{error_format, error_text};

/// `string replace`'s switches, pattern and replacement.
#[derive(Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each is one switch of the subcommand's command line, set by its own option"
)]
pub(super) struct Replace<'args> {
    /// `--all`: every match replaced, not the first alone.
    all: bool,
    /// `--filter`: only the inputs where something was replaced written.
    filter: bool,
    /// `--ignore-case`: matched without regard to case.
    ignore_case: bool,
    /// `--quiet`: nothing written, the status alone.
    quiet: bool,
    /// `--regex`: the pattern a regular expression.
    regex: bool,
    /// The pattern, the first argument.
    pattern: &'args wstr,
    /// The replacement, the second.
    replacement: &'args wstr,
    /// `--max-matches`: the inputs replaced in before it stops.
    max_matches: Option<NonZeroUsize>,
}

impl<'args> StringSubCommand<'args> for Replace<'args> {
    const LONG_OPTIONS: &'static [WOption<'static>] = &[
        wopt(L!("all"), NoArgument, 'a'),
        wopt(L!("filter"), NoArgument, 'f'),
        wopt(L!("ignore-case"), NoArgument, 'i'),
        wopt(L!("quiet"), NoArgument, 'q'),
        wopt(L!("regex"), NoArgument, 'r'),
        wopt(L!("max-matches"), RequiredArgument, 'm'),
    ];
    const SHORT_OPTIONS: &'static wstr = L!("afiqrm:");

    fn parse_opt(
        &mut self,
        option: char,
        argument: Option<&wstr>,
    ) -> Result<(), OptionRefused<'_>> {
        match (option, argument) {
            ('a', _) => self.all = true,
            ('f', _) => self.filter = true,
            ('i', _) => self.ignore_case = true,
            ('q', _) => self.quiet = true,
            ('r', _) => self.regex = true,
            ('m', Some(argument)) => {
                let max = fish_wcstoul(argument)
                    .ok()
                    .and_then(|max| usize::try_from(max).ok())
                    .and_then(NonZeroUsize::new)
                    .ok_or_else(|| error_format!(Error::INVALID_MAX_MATCHES, argument))?;
                self.max_matches = Some(max);
            }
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
        let cmd = L!("string");
        let subcmd = args[0];
        let Some(pattern) = args.get(*optind).copied() else {
            error_text!(Error::MISSING_ARG)
                .subcmd(cmd, subcmd)
                .finish(streams);
            return Err(STATUS_INVALID_ARGS);
        };
        *optind += 1;
        let Some(replacement) = args.get(*optind).copied() else {
            error_format!(Error::UNEXP_ARG_COUNT, 2, 1)
                .subcmd(cmd, subcmd)
                .finish(streams);
            return Err(STATUS_INVALID_ARGS);
        };
        *optind += 1;

        self.pattern = pattern;
        self.replacement = replacement;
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

        let substitution = match StringReplacer::new(self.pattern, self.replacement, self) {
            Ok(substitution) => substitution,
            Err(refused) => {
                refused.print_error(args, streams);
                return Err(STATUS_INVALID_ARGS);
            }
        };

        let mut replace_count = 0;

        for InputValue { arg, want_newline } in arguments(args, optind, streams) {
            let (replaced, result) = match substitution.replace(arg) {
                Ok(replaced) => replaced,
                Err(error) => {
                    error_format!(
                        "Regular expression substitute error: %s",
                        error.error_message()
                    )
                    .subcmd(cmd, subcmd)
                    .finish(streams);
                    return Err(STATUS_INVALID_ARGS);
                }
            };
            replace_count += usize::from(replaced);

            if !self.quiet && (!self.filter || replaced) {
                streams.out.append(&result);
                if want_newline {
                    streams.out.append('\n');
                }
            }

            if self.quiet && replace_count > 0 {
                return Ok(());
            }
            if self
                .max_matches
                .is_some_and(|max| max.get() == replace_count)
            {
                return Ok(());
            }
        }

        if replace_count > 0 {
            Ok(())
        } else {
            Err(STATUS_CMD_ERROR)
        }
    }
}

/// How `string replace` replaces: by a compiled regular expression or by
/// a literal text.
enum StringReplacer<'args, 'opts> {
    /// By a regular expression.
    Regex {
        /// The replacement, its escapes read unless the feature
        /// `regex-easyesc` keeps them.
        replacement: WString,
        /// The compiled pattern, boxed as the larger of the two.
        regex: Box<Regex>,
        /// The subcommand's switches.
        opts: &'opts Replace<'args>,
    },
    /// By a literal text.
    Literal {
        /// The pattern, in lower case where case is ignored.
        pattern: Cow<'args, wstr>,
        /// The replacement as written.
        replacement: Cow<'args, wstr>,
        /// The subcommand's switches.
        opts: &'opts Replace<'args>,
    },
}

impl<'args, 'opts> StringReplacer<'args, 'opts> {
    /// `arg` with its escapes read, or `None` where one is no escape.
    fn interpret_escape(arg: &'args wstr) -> Option<WString> {
        use atomos_aosh_common::unescape_one;

        let mut result: WString = WString::with_capacity(arg.len());
        let mut cursor = arg;
        while !cursor.is_empty() {
            if cursor.char_at(0) == '\\' {
                let escape_len = unescape_one(cursor, &mut result, true, false)?;
                cursor = cursor.slice_from(escape_len);
            } else {
                result.push(cursor.char_at(0));
                cursor = cursor.slice_from(1);
            }
        }
        Some(result)
    }

    /// The replacer of `pattern` by `replacement` that `opts` asks for, or
    /// why the pattern or the replacement cannot be used.
    fn new(
        pattern: &'args wstr,
        replacement: &'args wstr,
        opts: &'opts Replace<'args>,
    ) -> Result<Self, PatternRefused> {
        let replacer = match (opts.regex, opts.ignore_case) {
            (true, _) => {
                let regex = RegexBuilder::new()
                    .caseless(opts.ignore_case)
                    // set to behave similarly to match, could probably be either enabled by default or
                    // allowed to be user-controlled here
                    .block_utf_pattern_directive(true)
                    .build(pattern.as_char_slice())
                    .map_err(|error| PatternRefused::Compile {
                        pattern: pattern.to_owned(),
                        error,
                    })?;

                let replacement = if feature_test(FeatureFlag::StringReplaceBackslash) {
                    replacement.to_owned()
                } else {
                    Self::interpret_escape(replacement).ok_or_else(|| {
                        PatternRefused::InvalidEscape {
                            replacement: replacement.to_owned(),
                        }
                    })?
                };
                Self::Regex {
                    replacement,
                    regex: Box::new(regex),
                    opts,
                }
            }
            (false, true) => Self::Literal {
                // previously we used wcsncasecmp but there is no equivalent function in Rust widestring
                // this should likely be handled by a using the `literal` option on our regex
                pattern: Cow::Owned(pattern.to_lowercase()),
                replacement: Cow::Owned(replacement.to_owned()),
                opts,
            },
            (false, false) => Self::Literal {
                pattern: Cow::Borrowed(pattern),
                replacement: Cow::Borrowed(replacement),
                opts,
            },
        };

        Ok(replacer)
    }

    /// `arg` with the pattern's matches replaced, and whether there was
    /// one; or PCRE2's refusal of the substitution.
    fn replace<'a>(
        &self,
        arg: Cow<'a, wstr>,
    ) -> Result<(bool, Cow<'a, wstr>), atomos_aosh_pcre2::Error> {
        match self {
            StringReplacer::Regex {
                replacement,
                regex,
                opts,
            } => {
                let substituted = if opts.all {
                    regex.replace_all(arg.as_char_slice(), replacement.as_char_slice(), true)
                } else {
                    regex.replace(arg.as_char_slice(), replacement.as_char_slice(), true)
                }?;

                Ok(match substituted {
                    Cow::Borrowed(_slice_of_arg) => (false, arg),
                    Cow::Owned(characters) => (true, Cow::Owned(WString::from_chars(characters))),
                })
            }
            StringReplacer::Literal {
                pattern,
                replacement,
                opts,
            } => {
                if pattern.is_empty() {
                    return Ok((false, arg));
                }

                // a premature optimization would be to alloc larger if we have replacement.len() > pattern.len()
                let mut result = WString::with_capacity(arg.len());

                let subject = if opts.ignore_case {
                    arg.to_lowercase()
                } else {
                    arg.as_ref().to_owned()
                };

                let mut offset = 0;
                while let Some(index) = subject[offset..].find(pattern.as_char_slice()) {
                    result.push_utfstr(&subject[offset..offset + index]);
                    result.push_utfstr(&replacement);
                    offset += index + pattern.len();
                    if !opts.all {
                        break;
                    }
                }
                if offset == 0 {
                    return Ok((false, arg));
                }
                result.push_utfstr(&arg[offset..]);

                Ok((true, Cow::Owned(result)))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_aosh_feature_flags::{FeatureFlag, with_overridden_feature};

    use crate::builtins::prelude::*;
    use crate::builtins::shared::tests::script;
    use crate::builtins::string::tests::{each_holds, string_with};

    /// Verifies: REQ-SHELL-152. Technique: partition. Oracle: specification.
    /// fish's `doc_src/cmds/string-replace.rst` and `tests/checks/string.fish`:
    /// the first match of a literal pattern replaced, every one with
    /// `--all`, without regard to case with `--ignore-case`; status 0 where
    /// one was replaced; `--filter` writes only those.
    #[test]
    fn replace_substitutes_a_literal_pattern() {
        each_holds(&[
            (&["replace", ""], STATUS_INVALID_ARGS, ""),
            (&["replace", "", ""], STATUS_CMD_ERROR, ""),
            (&["replace", "", "", ""], STATUS_CMD_ERROR, "\n"),
            (&["replace", "", "", " "], STATUS_CMD_ERROR, " \n"),
            (&["replace", "a", "b", ""], STATUS_CMD_ERROR, "\n"),
            (&["replace", "a", "b", "a"], STATUS_CMD_OK, "b\n"),
            (&["replace", "a", "b", "xax"], STATUS_CMD_OK, "xbx\n"),
            (
                &["replace", "a", "b", "xax", "axa"],
                STATUS_CMD_OK,
                "xbx\nbxa\n",
            ),
            (
                &["replace", "bar", "x", "red barn"],
                STATUS_CMD_OK,
                "red xn\n",
            ),
            (
                &["replace", "x", "bar", "red xn"],
                STATUS_CMD_OK,
                "red barn\n",
            ),
            (&["replace", "--", "x", "-", "xyz"], STATUS_CMD_OK, "-yz\n"),
            (&["replace", "--", "y", "-", "xyz"], STATUS_CMD_OK, "x-z\n"),
            (&["replace", "--", "z", "-", "xyz"], STATUS_CMD_OK, "xy-\n"),
            (&["replace", "-i", "z", "X", "_Z_"], STATUS_CMD_OK, "_X_\n"),
            (&["replace", "-a", "a", "A", "aaa"], STATUS_CMD_OK, "AAA\n"),
            (&["replace", "-i", "a", "z", "AAA"], STATUS_CMD_OK, "zAA\n"),
            (&["replace", "-q", "x", ">x<", "x"], STATUS_CMD_OK, ""),
            (&["replace", "-q", "x", "y", "a"], STATUS_CMD_ERROR, ""),
            (&["replace", "-a", "x", "", "xxx"], STATUS_CMD_OK, "\n"),
            (
                &["replace", "-a", "***", "_", "*****"],
                STATUS_CMD_OK,
                "_**\n",
            ),
            (
                &["replace", "-a", "***", "***", "******"],
                STATUS_CMD_OK,
                "******\n",
            ),
            (
                &["replace", "-a", "a", "b", "xax", "axa"],
                STATUS_CMD_OK,
                "xbx\nbxb\n",
            ),
            (
                &["replace", "is", "was", "blue is my favorite"],
                STATUS_CMD_OK,
                "blue was my favorite\n",
            ),
            (
                &[
                    "replace", "--filter", "x", "X", "abc", "axc", "x", "def", "jkx",
                ],
                STATUS_CMD_OK,
                "aXc\nX\njkX\n",
            ),
            (
                &["replace", "--filter", "y", "Y", "abc", "axc"],
                STATUS_CMD_ERROR,
                "",
            ),
            (
                &["replace", "-m", "1", "a", "b", "xax", "axa"],
                STATUS_CMD_OK,
                "xbx\n",
            ),
        ]);
    }

    /// Verifies: REQ-SHELL-154. Technique: partition. Oracle: specification.
    /// fish's `doc_src/cmds/string-replace.rst` and `tests/checks/string.fish`:
    /// with `--regex` the pattern is a PCRE2 expression, the replacement may
    /// name its groups as `$n`; a pattern that does not compile, a group
    /// that does not exist and an unknown name are refused.
    #[test]
    fn replace_substitutes_a_regular_expression() {
        each_holds(&[
            (&["replace", "-r"], STATUS_INVALID_ARGS, ""),
            (&["replace", "-r", ""], STATUS_INVALID_ARGS, ""),
            (&["replace", "-r", "", ""], STATUS_CMD_ERROR, ""),
            (&["replace", "-r", "", "", ""], STATUS_CMD_OK, "\n"),
            (&["replace", "-r", "", "", " "], STATUS_CMD_OK, " \n"),
            (&["replace", "-r", "a", "b", ""], STATUS_CMD_ERROR, "\n"),
            (&["replace", "-r", "a", "b", "a"], STATUS_CMD_OK, "b\n"),
            (&["replace", "-r", ".", "x", "abc"], STATUS_CMD_OK, "xbc\n"),
            (&["replace", "-r", ".", "", "abc"], STATUS_CMD_OK, "bc\n"),
            (
                &["replace", "-r", "(\\w)(\\w)", "$2$1", "ab"],
                STATUS_CMD_OK,
                "ba\n",
            ),
            (
                &["replace", "-r", "(\\w)", "$1$1", "ab"],
                STATUS_CMD_OK,
                "aab\n",
            ),
            (
                &["replace", "-r", "-a", ".", "x", "abc"],
                STATUS_CMD_OK,
                "xxx\n",
            ),
            (
                &["replace", "-r", "-a", "(\\w)", "$1$1", "ab"],
                STATUS_CMD_OK,
                "aabb\n",
            ),
            (
                &["replace", "-r", "-a", ".", "", "abc"],
                STATUS_CMD_OK,
                "\n",
            ),
            (
                &["replace", "-r", "a", "x", "bc", "cd", "de"],
                STATUS_CMD_ERROR,
                "bc\ncd\nde\n",
            ),
            (
                &["replace", "-r", "a", "x", "aba", "caa"],
                STATUS_CMD_OK,
                "xba\ncxa\n",
            ),
            (
                &["replace", "-r", "-a", "a", "x", "aba", "caa"],
                STATUS_CMD_OK,
                "xbx\ncxx\n",
            ),
            (
                &["replace", "-r", "-i", "A", "b", "xax"],
                STATUS_CMD_OK,
                "xbx\n",
            ),
            (
                &["replace", "-r", "-i", "[a-z]", ".", "1A2B"],
                STATUS_CMD_OK,
                "1.2B\n",
            ),
            (
                &["replace", "-r", "A", "b", "xax"],
                STATUS_CMD_ERROR,
                "xax\n",
            ),
            (&["replace", "-r", "a", "$1", "a"], STATUS_INVALID_ARGS, ""),
            (
                &["replace", "-r", "(a)", "$2", "a"],
                STATUS_INVALID_ARGS,
                "",
            ),
            (&["replace", "-r", "*", ".", "a"], STATUS_INVALID_ARGS, ""),
            (&["replace", "-ra", "x", "\\c"], STATUS_CMD_ERROR, ""),
            (
                &["replace", "-r", "^(.)", "\t$1", "abc", "x"],
                STATUS_CMD_OK,
                "\tabc\n\tx\n",
            ),
            (
                &[
                    "replace",
                    "-r",
                    "(\\w+)\\s+(\\w+)",
                    "$2 $1 $$",
                    "left right",
                ],
                STATUS_CMD_OK,
                "right left $\n",
            ),
            (
                &[
                    "replace", "--regex", "-f", "\\d", "X", "1bc", "axc", "2", "d3f",
                ],
                STATUS_CMD_OK,
                "Xbc\nX\ndXf\n",
            ),
        ]);
    }

    /// Verifies: REQ-SHELL-154. Technique: partition. Oracle: specification.
    /// fish's `tests/checks/string.fish`: a substitution that names a group
    /// that does not exist and a pattern that does not compile are refused,
    /// each with PCRE2's reason.
    #[test]
    fn replace_refuses_a_regular_expression_it_cannot_use() {
        assert_eq!(
            string_with(&["replace", "-r", "o", "${bad_name}", "foobar"]).error,
            "string replace: Regular expression substitute error: unknown substring\n"
        );
        assert_eq!(
            string_with(&["replace", "-r", "(*UTF).*", "aaa"]).error,
            "string replace: Regular expression compile error: using UTF is disabled by the \
             application\nstring replace: (*UTF).*\nstring replace:      ^\n"
        );
    }

    /// Verifies: REQ-SHELL-154. Technique: partition. Oracle: specification.
    /// fish's `doc_src/cmds/string-replace.rst` ("REPLACEMENT can contain
    /// C-style escape sequences") and `tests/checks/string.fish`: without the
    /// feature regex-easyesc the replacement's escapes are read, and one
    /// that is none is refused.
    #[test]
    fn without_easy_escapes_a_replacement_s_escapes_are_read() {
        with_overridden_feature(FeatureFlag::StringReplaceBackslash, false, || {
            each_holds(&[(
                &["replace", "-r", "o", "<\\x41>", "foo"],
                STATUS_CMD_OK,
                "f<A>o\n",
            )]);
            let refused = string_with(&["replace", "-r", "o", "\\c", "--", "foo"]);
            assert_eq!(
                (refused.status, refused.error.as_str()),
                (
                    STATUS_INVALID_ARGS,
                    "string replace: Invalid escape sequence in pattern \"\\c\"\n"
                )
            );
        });
    }

    /// Verifies: REQ-SHELL-152. Technique: partition. Oracle: specification.
    /// fish's `tests/checks/string.fish`: a missing pattern or replacement and
    /// a `--max-matches` that is no positive number are refused.
    #[test]
    fn replace_refuses_missing_arguments_and_bad_maxima() {
        for (arguments, error) in [
            (&["replace"][..], "string replace: missing argument\n"),
            (
                &["replace", "one"],
                "string replace: expected 2 arguments; got 1\n",
            ),
            (
                &["replace", "--max-matches", "abc"],
                "string replace: Invalid max matches value 'abc'\n",
            ),
            (
                &["replace", "--max-matches", "-1"],
                "string replace: Invalid max matches value '-1'\n",
            ),
            (
                &["replace", "-m", "0", "a", "b"],
                "string replace: Invalid max matches value '0'\n",
            ),
            (
                &["replace", "--max-matches", "99999999999999999999"],
                "string replace: Invalid max matches value '99999999999999999999'\n",
            ),
        ] {
            let answer = string_with(arguments);
            assert_eq!(
                (answer.status, answer.error.as_str()),
                (STATUS_INVALID_ARGS, error)
            );
        }
    }

    /// Verifies: REQ-SHELL-152. Technique: partition. Oracle: specification.
    /// fish's `tests/checks/string.fish`: `--max-matches` stops after that
    /// many inputs replaced in, reading standard input.
    #[test]
    fn replace_stops_after_its_maximum_of_matching_inputs() {
        let filtered = script(
            "printf 'dog\\ncat\\nbat\\n' | string replace -rf --max-matches 1 'at$' aught",
            None,
        );
        assert_eq!(
            (filtered.status, filtered.output.as_str()),
            (STATUS_CMD_OK, "caught\n")
        );
        let all = script(
            "printf 'dog\\ncat\\nbat' | string replace -r --max-matches 1 '^c' h",
            None,
        );
        assert_eq!(
            (all.status, all.output.as_str()),
            (STATUS_CMD_OK, "dog\nhat\n")
        );
        let last = script("printf 'dog\\nbat' | string replace a i", None);
        assert_eq!(
            (last.status, last.output.as_str()),
            (STATUS_CMD_OK, "dog\nbit")
        );
    }
}
