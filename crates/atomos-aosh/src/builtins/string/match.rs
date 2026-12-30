// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/string/match.rs`; its names by atomos's
//! rules, the message catalogue's look-up cut, its items documented and its
//! tests split by concern.
//!
//! `string match`: the inputs a pattern matches -- a wildcard pattern, or
//! with `--regex` a regular expression whose named groups set variables --
//! written whole, as their matches, or as their places.

use std::collections::HashMap;
use std::num::NonZeroUsize;

use atomos_aosh_pcre2::utf32::{Captures, Regex, RegexBuilder};
use atomos_aosh_widestring::{ANY_STRING, str2wcstring};

use super::{OptionRefused, PatternRefused, StringSubCommand, arguments};
use crate::builtins::prelude::*;
use crate::env::EnvVar;
use crate::error_format;
use crate::flog::flog;
use crate::parse_util::unescape_wildcards;
use crate::parser::ParserEnvSetMode;
use crate::wildcard::wildcard_match;

/// `string match`'s switches and pattern.
#[derive(Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each is one switch of the subcommand's command line, set by its own option"
)]
pub(super) struct Match<'args> {
    /// `--all`: every match of a regular expression, not the first alone.
    all: bool,
    /// `--entire`: the whole input written where it matches.
    entire: bool,
    /// `--groups-only`: only the groups of a match written.
    groups_only: bool,
    /// `--ignore-case`: matched without regard to case.
    ignore_case: bool,
    /// `--invert`: the inputs that do not match.
    invert: bool,
    /// `--quiet`: nothing written, the status alone.
    quiet: bool,
    /// `--regex`: the pattern a regular expression.
    regex: bool,
    /// `--index`: each match's place and length, not its text.
    index: bool,
    /// The pattern, the first argument.
    pattern: &'args wstr,
    /// `--max-matches`: the matching inputs read before it stops.
    max_matches: Option<NonZeroUsize>,
}

impl<'args> StringSubCommand<'args> for Match<'args> {
    const LONG_OPTIONS: &'static [WOption<'static>] = &[
        wopt(L!("all"), NoArgument, 'a'),
        wopt(L!("entire"), NoArgument, 'e'),
        wopt(L!("groups-only"), NoArgument, 'g'),
        wopt(L!("ignore-case"), NoArgument, 'i'),
        wopt(L!("invert"), NoArgument, 'v'),
        wopt(L!("quiet"), NoArgument, 'q'),
        wopt(L!("regex"), NoArgument, 'r'),
        wopt(L!("index"), NoArgument, 'n'),
        wopt(L!("max-matches"), RequiredArgument, 'm'),
    ];
    const SHORT_OPTIONS: &'static wstr = L!("aegivqrnm:");

    fn parse_opt(
        &mut self,
        option: char,
        argument: Option<&wstr>,
    ) -> Result<(), OptionRefused<'_>> {
        match (option, argument) {
            ('a', _) => self.all = true,
            ('e', _) => self.entire = true,
            ('g', _) => self.groups_only = true,
            ('i', _) => self.ignore_case = true,
            ('v', _) => self.invert = true,
            ('q', _) => self.quiet = true,
            ('r', _) => self.regex = true,
            ('n', _) => self.index = true,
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
        let Some(arg) = args.get(*optind).copied() else {
            error_format!(Error::MISSING_ARG)
                .subcmd(cmd, subcmd)
                .finish(streams);
            return Err(STATUS_INVALID_ARGS);
        };
        *optind += 1;
        self.pattern = arg;
        Ok(())
    }

    fn handle(
        &mut self,
        parser: &mut Parser,
        streams: &mut IoStreams,
        optind: &mut usize,
        args: &[&wstr],
    ) -> Result<(), ErrorCode> {
        let cmd = L!("string");
        let subcmd = args[0];

        if self.entire && self.index {
            error_format!(
                Error::INVALID_OPT_COMBO_WITH_CTX,
                L!("--entire and --index are mutually exclusive")
            )
            .subcmd(cmd, subcmd)
            .finish(streams);
            return Err(STATUS_INVALID_ARGS);
        }

        if self.invert && self.groups_only {
            error_format!(
                Error::INVALID_OPT_COMBO_WITH_CTX,
                L!("--invert and --groups-only are mutually exclusive")
            )
            .subcmd(cmd, subcmd)
            .finish(streams);
            return Err(STATUS_INVALID_ARGS);
        }

        if self.entire && self.groups_only {
            error_format!(
                Error::INVALID_OPT_COMBO_WITH_CTX,
                L!("--entire and --groups-only are mutually exclusive")
            )
            .subcmd(cmd, subcmd)
            .finish(streams);
            return Err(STATUS_INVALID_ARGS);
        }

        let mut matcher = match StringMatcher::new(self.pattern, self) {
            Ok(matcher) => matcher,
            Err(refused) => {
                refused.print_error(args, streams);
                return Err(STATUS_INVALID_ARGS);
            }
        };

        for InputValue { arg, .. } in arguments(args, optind, streams) {
            if let Err(error) = matcher.report_matches(arg.as_ref(), streams) {
                flog!(
                    error,
                    "pcre2_match unexpected error:",
                    error.error_message()
                );
            }
            let match_count = matcher.match_count();
            if self.quiet && match_count > 0
                || self.max_matches.is_some_and(|max| max.get() == match_count)
            {
                break;
            }
        }

        let match_count = matcher.match_count();
        if let StringMatcher::Regex(regex_matcher) = matcher {
            for (name, values) in regex_matcher.first_match_captures {
                parser.set_var(&WString::from(name), ParserEnvSetMode::default(), values);
            }
        }

        if match_count > 0 {
            Ok(())
        } else {
            Err(STATUS_CMD_ERROR)
        }
    }
}

/// The matcher of a regular expression.
struct RegexMatcher<'opts, 'args> {
    /// The compiled pattern.
    regex: Regex,
    /// The inputs matched so far.
    total_matched: usize,
    /// The values of each named group in the first matching input.
    first_match_captures: HashMap<String, Vec<WString>>,
    /// The subcommand's switches.
    opts: &'opts Match<'args>,
}

/// The matcher of a wildcard pattern.
struct WildCardMatcher<'opts, 'args> {
    /// The pattern, its wildcards read, in lower case where case is
    /// ignored, and with a `*` at each end for `--entire`.
    pattern: WString,
    /// The inputs matched so far.
    total_matched: usize,
    /// The subcommand's switches.
    opts: &'opts Match<'args>,
}

/// The matcher `string match` asks for.
enum StringMatcher<'opts, 'args> {
    /// By a regular expression, boxed as the larger of the two.
    Regex(Box<RegexMatcher<'opts, 'args>>),
    /// By a wildcard pattern.
    WildCard(WildCardMatcher<'opts, 'args>),
}

impl<'opts, 'args> StringMatcher<'opts, 'args> {
    /// The matcher of `pattern` that `opts` asks for, or why the pattern
    /// cannot be used.
    fn new(
        pattern: &'args wstr,
        opts: &'opts Match<'args>,
    ) -> Result<StringMatcher<'opts, 'args>, PatternRefused> {
        if opts.regex {
            Ok(Self::Regex(Box::new(RegexMatcher::new(pattern, opts)?)))
        } else {
            Ok(Self::WildCard(WildCardMatcher::new(pattern, opts)))
        }
    }

    /// Writes what `arg` matches, as the switches ask, or PCRE2's refusal.
    fn report_matches(
        &mut self,
        arg: &wstr,
        streams: &mut IoStreams,
    ) -> Result<(), atomos_aosh_pcre2::Error> {
        match self {
            Self::Regex(matcher) => matcher.report_matches(arg, streams)?,
            Self::WildCard(matcher) => matcher.report_matches(arg, streams),
        }
        Ok(())
    }

    /// The inputs matched so far.
    fn match_count(&self) -> usize {
        match self {
            Self::Regex(matcher) => matcher.total_matched,
            Self::WildCard(matcher) => matcher.total_matched,
        }
    }
}

/// Whether one input matched, as `--invert` counts it, with its groups.
enum MatchResult<'a> {
    /// It does not count as a match.
    NoMatch,
    /// It counts, with its groups where the pattern matched it.
    Match(Option<Captures<'a>>),
}

impl<'opts, 'args> RegexMatcher<'opts, 'args> {
    /// The matcher of `pattern` compiled as `opts` asks, or why it cannot
    /// be used.
    fn new(
        pattern: &'args wstr,
        opts: &'opts Match<'args>,
    ) -> Result<RegexMatcher<'opts, 'args>, PatternRefused> {
        let regex = RegexBuilder::new()
            .caseless(opts.ignore_case)
            // UTF-mode can be enabled with `(*UTF)` https://www.pcre.org/current/doc/html/pcre2unicode.html
            // we use the capture group names to set local variables, and those are limited
            // to ascii-alphanumerics and underscores in non-UTF-mode
            // https://www.pcre.org/current/doc/html/pcre2syntax.html#SEC13
            // we can probably relax this limitation as long as we ensure
            // the capture group names are valid variable names
            .block_utf_pattern_directive(true)
            .build(pattern.as_char_slice())
            .map_err(|error| PatternRefused::Compile {
                pattern: pattern.to_owned(),
                error,
            })?;

        Self::validate_capture_group_names(regex.capture_names())?;

        let first_match_captures = regex
            .capture_names()
            .iter()
            .filter_map(|name| name.as_ref().map(|name| (name.to_owned(), Vec::new())))
            .collect();
        Ok(Self {
            regex,
            total_matched: 0,
            first_match_captures,
            opts,
        })
    }

    /// Writes the matches of `arg` -- every one with `--all` -- and keeps
    /// the groups of the first matching input; or PCRE2's refusal.
    fn report_matches(
        &mut self,
        arg: &wstr,
        streams: &mut IoStreams,
    ) -> Result<(), atomos_aosh_pcre2::Error> {
        let mut iter = self.regex.captures_iter(arg.as_char_slice());
        let cg = iter.next().transpose()?;
        let result = self.report_match(arg, cg, streams);

        let mut populate_captures = false;
        if let MatchResult::Match(actual) = &result {
            populate_captures = self.total_matched == 0;
            self.total_matched += 1;

            if populate_captures {
                Self::populate_captures_from_match(
                    &mut self.first_match_captures,
                    self.opts,
                    actual.as_ref(),
                );
            }
        }

        if !self.opts.invert && self.opts.all {
            // we are guaranteed to match as long as ops.invert is false
            while let MatchResult::Match(cg) =
                self.report_match(arg, iter.next().transpose()?, streams)
            {
                if populate_captures {
                    Self::populate_captures_from_match(
                        &mut self.first_match_captures,
                        self.opts,
                        cg.as_ref(),
                    );
                }
            }
        }
        Ok(())
    }

    /// Adds the named groups of the match `cg` to `first_match_captures`,
    /// an empty value for a group that did not take part where `--all`
    /// keeps the groups' values in step.
    fn populate_captures_from_match(
        first_match_captures: &mut HashMap<String, Vec<WString>>,
        opts: &Match<'args>,
        cg: Option<&Captures<'_>>,
    ) {
        for (name, captures) in first_match_captures.iter_mut() {
            // If there are multiple named groups and --all was used, we need to ensure that
            // the indexes are always in sync between the variables. If an optional named
            // group didn't match but its brethren did, we need to make sure to put
            // *something* in the resulting array, and unfortunately fish doesn't support
            // empty/null members so we're going to have to use an empty string as the
            // sentinel value.

            if let Some(group) = cg.as_ref().and_then(|cg| cg.name(&name.clone())) {
                captures.push(WString::from(group.as_bytes()));
            } else if opts.all {
                captures.push(WString::new());
            }
        }
    }

    /// Refuses a group's name that would set a read-only variable.
    fn validate_capture_group_names(
        capture_group_names: &[Option<String>],
    ) -> Result<(), PatternRefused> {
        for name in capture_group_names.iter().filter_map(Option::as_ref) {
            let wide_name = str2wcstring(name);
            if EnvVar::flags_for(&wide_name).read_only {
                return Err(PatternRefused::InvalidCaptureGroupName { name: wide_name });
            }
        }
        Ok(())
    }

    /// Writes the match `cg` of `arg`, or `arg` itself where it did not
    /// match and `--invert` asks for it; and whether it counts.
    fn report_match<'a>(
        &self,
        arg: &'a wstr,
        cg: Option<Captures<'a>>,
        streams: &mut IoStreams,
    ) -> MatchResult<'a> {
        let Some(cg) = cg else {
            if self.opts.invert && !self.opts.quiet {
                if self.opts.index {
                    streams.out.append(&sprintf!("1 %u\n", arg.len()));
                } else {
                    streams.out.appendln(arg);
                }
            }
            return if self.opts.invert {
                MatchResult::Match(None)
            } else {
                MatchResult::NoMatch
            };
        };

        if self.opts.invert {
            return MatchResult::NoMatch;
        }

        if self.opts.quiet {
            return MatchResult::Match(Some(cg));
        }

        if self.opts.entire {
            streams.out.appendln(arg);
        }

        let start = usize::from(self.opts.entire || self.opts.groups_only);

        for group in (start..cg.len()).filter_map(|index| cg.get(index)) {
            if self.opts.index {
                streams.out.append(&sprintf!(
                    "%u %u\n",
                    group.start() + 1,
                    group.end() - group.start()
                ));
            } else {
                streams.out.appendln(&arg[group.start()..group.end()]);
            }
        }

        MatchResult::Match(Some(cg))
    }
}

impl<'opts, 'args> WildCardMatcher<'opts, 'args> {
    /// The matcher of the wildcard pattern `pattern` as `opts` asks.
    fn new(pattern: &'args wstr, opts: &'opts Match<'args>) -> Self {
        let mut wildcard_pattern = unescape_wildcards(pattern);
        if opts.ignore_case {
            wildcard_pattern = wildcard_pattern.to_lowercase();
        }
        if opts.entire {
            if wildcard_pattern.is_empty() {
                wildcard_pattern.push(ANY_STRING);
            } else {
                if wildcard_pattern.char_at(0) != ANY_STRING {
                    wildcard_pattern.insert(0, ANY_STRING);
                }
                if wildcard_pattern.char_at(wildcard_pattern.len() - 1) != ANY_STRING {
                    wildcard_pattern.push(ANY_STRING);
                }
            }
        }
        WildCardMatcher {
            pattern: wildcard_pattern,
            total_matched: 0,
            opts,
        }
    }

    /// Writes `arg` where it matches, or with `--invert` where it does not.
    fn report_matches(&mut self, arg: &wstr, streams: &mut IoStreams) {
        // Note: --all is a no-op for glob matching since the pattern is always matched
        // against the entire argument.
        let subject = if self.opts.ignore_case {
            arg.to_lowercase()
        } else {
            arg.to_owned()
        };
        let matched = wildcard_match(subject, &self.pattern, false);

        if matched ^ self.opts.invert {
            self.total_matched += 1;
            if !self.opts.quiet {
                if self.opts.index {
                    streams.out.append(&sprintf!("1 %u\n", arg.len()));
                } else {
                    streams.out.appendln(arg);
                }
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

    /// Verifies: REQ-SHELL-147. Technique: partition. Oracle: specification.
    /// fish's `doc_src/cmds/string-match.rst`: a wildcard pattern matches the
    /// whole input, `*` any text, `\*` a star; matching inputs are written,
    /// status 0 where one matched.
    #[test]
    fn match_writes_the_inputs_a_wildcard_pattern_matches() {
        each_holds(&[
            (&["match"], STATUS_INVALID_ARGS, ""),
            (&["match", ""], STATUS_CMD_ERROR, ""),
            (&["match", "", ""], STATUS_CMD_OK, "\n"),
            (&["match", "*", ""], STATUS_CMD_OK, "\n"),
            (&["match", "**", ""], STATUS_CMD_OK, "\n"),
            (&["match", "*", "xyzzy"], STATUS_CMD_OK, "xyzzy\n"),
            (&["match", "**", "plugh"], STATUS_CMD_OK, "plugh\n"),
            (&["match", "a*b", "axxb"], STATUS_CMD_OK, "axxb\n"),
            (&["match", "a*", "axxb"], STATUS_CMD_OK, "axxb\n"),
            (&["match", "*a", "xxa"], STATUS_CMD_OK, "xxa\n"),
            (&["match", "*a*", "axa"], STATUS_CMD_OK, "axa\n"),
            (&["match", "*a*", "xax"], STATUS_CMD_OK, "xax\n"),
            (&["match", "*a*", "bxa"], STATUS_CMD_OK, "bxa\n"),
            (&["match", "*a", "a"], STATUS_CMD_OK, "a\n"),
            (&["match", "a*", "a"], STATUS_CMD_OK, "a\n"),
            (&["match", "a*b*c", "axxbyyc"], STATUS_CMD_OK, "axxbyyc\n"),
            (&["match", "\\*", "*"], STATUS_CMD_OK, "*\n"),
            (&["match", "a*\\", "abc\\"], STATUS_CMD_OK, "abc\\\n"),
            (&["match", "a*b", "axxbc"], STATUS_CMD_ERROR, ""),
            (&["match", "*b", "bbba"], STATUS_CMD_ERROR, ""),
            (
                &["match", "0x[0-9a-fA-F][0-9a-fA-F]", "0xbad"],
                STATUS_CMD_ERROR,
                "",
            ),
            (
                &["match", "-a", "*", "ab", "cde"],
                STATUS_CMD_OK,
                "ab\ncde\n",
            ),
            (&["match", "*", "ab", "cde"], STATUS_CMD_OK, "ab\ncde\n"),
            (&["match", "-n", "*d*", "cde"], STATUS_CMD_OK, "1 3\n"),
            (&["match", "-n", "*x*", "cde"], STATUS_CMD_ERROR, ""),
            (&["match", "-q", "a*", "b", "c"], STATUS_CMD_ERROR, ""),
            (&["match", "-q", "a*", "b", "a"], STATUS_CMD_OK, ""),
            (&["match", "-i", "a**B", "Axxb"], STATUS_CMD_OK, "Axxb\n"),
        ]);
    }

    /// Verifies: REQ-SHELL-147. Technique: partition. Oracle: specification.
    /// fish's `doc_src/cmds/string-match.rst`: `--entire` matches anywhere in
    /// the input, `--invert` writes the inputs that do not match (with
    /// `--index` as `1` and their length), `--max-matches` stops after so
    /// many.
    #[test]
    fn match_s_switches_shape_a_wildcard_match() {
        each_holds(&[
            (&["match", "-e", "b", "abc", "xyz"], STATUS_CMD_OK, "abc\n"),
            (&["match", "-e", "*b", "abc"], STATUS_CMD_OK, "abc\n"),
            (&["match", "-e", "b*", "abc"], STATUS_CMD_OK, "abc\n"),
            (&["match", "-e", "", "abc"], STATUS_CMD_OK, "abc\n"),
            (&["match", "-v", "a*", "abc", "xyz"], STATUS_CMD_OK, "xyz\n"),
            (
                &["match", "-v", "-n", "a*", "abc", "xyz"],
                STATUS_CMD_OK,
                "1 3\n",
            ),
            (
                &["match", "-v", "-q", "a*", "abc", "xyz"],
                STATUS_CMD_OK,
                "",
            ),
            (&["match", "-m", "1", "*", "a", "b"], STATUS_CMD_OK, "a\n"),
        ]);
    }

    /// Verifies: REQ-SHELL-147. Technique: partition. Oracle: specification.
    /// fish's `tests/checks/string.fish`: `-m2` over standard input stops
    /// after the second match.
    #[test]
    fn match_stops_after_its_maximum_of_matches_on_standard_input() {
        let answer = script(
            "printf 'dog\\ncat\\nbat\\ngnat\\n' | string match -m2 '*at'",
            None,
        );
        assert_eq!(
            (answer.status, answer.output.as_str()),
            (STATUS_CMD_OK, "cat\nbat\n")
        );
    }

    /// Verifies: REQ-SHELL-147. Technique: decision-table. Oracle: specification.
    /// fish's `doc_src/cmds/string-match.rst` and `tests/checks/string.fish`:
    /// `--entire` with `--index` or `--groups-only`, `--invert` with
    /// `--groups-only`, a missing pattern and a `--max-matches` that is no
    /// positive number are refused.
    #[test]
    fn match_refuses_switches_that_exclude_each_other() {
        for (arguments, error) in [
            (
                &["match", "--entire", "--index", "foo", "foo"][..],
                "string match: invalid option combination, --entire and --index are mutually exclusive\n",
            ),
            (
                &["match", "--entire", "--groups-only", "-r", "foo", "foo"],
                "string match: invalid option combination, --entire and --groups-only are mutually exclusive\n",
            ),
            (
                &["match", "--invert", "--groups-only", "-r", "foo", "foo"],
                "string match: invalid option combination, --invert and --groups-only are mutually exclusive\n",
            ),
            (&["match"], "string match: missing argument\n"),
            (
                &["match", "-m0", "foo"],
                "string match: Invalid max matches value '0'\n",
            ),
        ] {
            let answer = string_with(arguments);
            assert_eq!(
                (answer.status, answer.error.as_str()),
                (STATUS_INVALID_ARGS, error)
            );
        }
    }

    /// Verifies: REQ-SHELL-148. Technique: partition. Oracle: specification.
    /// fish's `doc_src/cmds/string-match.rst`: with `--regex` the first match
    /// of a PCRE2 expression and then each of its groups is written --
    /// every match with `--all`, the places and lengths with `--index`.
    #[test]
    fn match_writes_a_regular_expression_s_match_and_groups() {
        each_holds(&[
            (&["match", "-r"], STATUS_INVALID_ARGS, ""),
            (&["match", "-r", ""], STATUS_CMD_ERROR, ""),
            (&["match", "-r", "", ""], STATUS_CMD_OK, "\n"),
            (&["match", "-r", ".", "a"], STATUS_CMD_OK, "a\n"),
            (&["match", "-r", ".*", ""], STATUS_CMD_OK, "\n"),
            (&["match", "-r", "a*b", "b"], STATUS_CMD_OK, "b\n"),
            (&["match", "-r", "a*b", "aab"], STATUS_CMD_OK, "aab\n"),
            (&["match", "-r", "-i", "a*b", "Aab"], STATUS_CMD_OK, "Aab\n"),
            (
                &["match", "-r", "-a", "a[bc]", "abadac"],
                STATUS_CMD_OK,
                "ab\nac\n",
            ),
            (
                &["match", "-r", "a", "xaxa", "axax"],
                STATUS_CMD_OK,
                "a\na\n",
            ),
            (
                &["match", "-r", "-a", "a", "xaxa", "axax"],
                STATUS_CMD_OK,
                "a\na\na\na\n",
            ),
            (&["match", "-r", "a[bc]", "abadac"], STATUS_CMD_OK, "ab\n"),
            (&["match", "-r", "-q", "a[bc]", "abadac"], STATUS_CMD_OK, ""),
            (&["match", "-r", "-q", "a[bc]", "ad"], STATUS_CMD_ERROR, ""),
            (
                &["match", "-r", "(a+)b(c)", "aabc"],
                STATUS_CMD_OK,
                "aabc\naa\nc\n",
            ),
            (
                &["match", "-r", "-a", "(a)b(c)", "abcabc"],
                STATUS_CMD_OK,
                "abc\na\nc\nabc\na\nc\n",
            ),
            (
                &["match", "-r", "(a)b(c)", "abcabc"],
                STATUS_CMD_OK,
                "abc\na\nc\n",
            ),
            (
                &["match", "-r", "(a|(z))(bc)", "abc"],
                STATUS_CMD_OK,
                "abc\na\nbc\n",
            ),
            (
                &["match", "-r", "-n", "a", "ada", "dad"],
                STATUS_CMD_OK,
                "1 1\n2 1\n",
            ),
            (
                &["match", "-r", "-n", "-a", "a", "bacadae"],
                STATUS_CMD_OK,
                "2 1\n4 1\n6 1\n",
            ),
            (
                &["match", "-r", "-n", "(a).*(b)", "a---b"],
                STATUS_CMD_OK,
                "1 5\n1 1\n5 1\n",
            ),
            (
                &["match", "-r", "-n", "(a)(b)", "ab"],
                STATUS_CMD_OK,
                "1 2\n1 1\n2 1\n",
            ),
            (
                &["match", "-r", "-n", "(a)(b)", "abab"],
                STATUS_CMD_OK,
                "1 2\n1 1\n2 1\n",
            ),
            (
                &["match", "-r", "-n", "-a", "(a)(b)", "abab"],
                STATUS_CMD_OK,
                "1 2\n1 1\n2 1\n3 2\n3 1\n4 1\n",
            ),
            (&["match", "-r", "*", ""], STATUS_INVALID_ARGS, ""),
            (&["match", "-r", "-a", "a*", "b"], STATUS_CMD_OK, "\n\n"),
            (
                &["match", "-r", "foo\\Kbar", "foobar"],
                STATUS_CMD_OK,
                "bar\n",
            ),
            (
                &["match", "-r", "(foo)\\Kbar", "foobar"],
                STATUS_CMD_OK,
                "bar\nfoo\n",
            ),
        ]);
    }

    /// Verifies: REQ-SHELL-148. Technique: partition. Oracle: specification.
    /// fish's `doc_src/cmds/string-match.rst`: with `--regex`, `--entire`
    /// writes the whole input before its groups, `--groups-only` the groups
    /// alone, `--invert` the inputs it does not match.
    #[test]
    fn match_s_switches_shape_a_regular_expression_s_match() {
        each_holds(&[
            (
                &[
                    "match",
                    "--entire",
                    "-r",
                    "a*b([xy]+)",
                    "abc",
                    "abxc",
                    "bye",
                ],
                STATUS_CMD_OK,
                "abxc\nx\nbye\ny\n",
            ),
            (
                &["match", "-r", "-g", "a(b)(c)", "xabc"],
                STATUS_CMD_OK,
                "b\nc\n",
            ),
            (
                &["match", "-r", "-v", "b", "abc", "xyz"],
                STATUS_CMD_OK,
                "xyz\n",
            ),
            (
                &["match", "-r", "-v", "-n", "b", "abc", "xyz"],
                STATUS_CMD_OK,
                "1 3\n",
            ),
            (&["match", "-r", "-v", "-q", "b", "xyz"], STATUS_CMD_OK, ""),
            (&["match", "-r", "-v", "b", "abc"], STATUS_CMD_ERROR, ""),
        ]);
    }

    /// Verifies: REQ-SHELL-148. Technique: partition. Oracle: specification.
    /// fish's `doc_src/cmds/string-match.rst`: a named group sets the variable
    /// of its name to its value in the first matching input -- to every
    /// value with `--all`, an empty one where an optional group did not
    /// take part -- and a group named after a read-only variable is refused.
    #[test]
    fn a_named_group_sets_its_variable() {
        let first = script(
            "string match -rq '(?<word>[a-z]+)' -- 12 abc def; echo $word",
            None,
        );
        assert_eq!(
            (first.status, first.output.as_str()),
            (STATUS_CMD_OK, "abc\n")
        );
        let all = script(
            "string match -rqa '(?<letter>[a-z])(?<digit>[0-9])?' -- a1b; string join , -- $letter; string join , -- $digit",
            None,
        );
        assert_eq!(all.output, "a,b\n1,\n");
        let absent = script(
            "string match -rq '(?<letter>[a-z])(?<digit>[0-9])?' -- b; count $digit",
            None,
        );
        assert_eq!(absent.output, "0\n");
        let refused = string_with(&["match", "-r", "(?<status>.)", "a"]);
        assert_eq!(
            (refused.status, refused.error.as_str()),
            (
                STATUS_INVALID_ARGS,
                "Modification of read-only variable \"status\" is not allowed\n"
            )
        );
    }

    /// Verifies: REQ-SHELL-148. Technique: partition. Oracle: specification.
    /// fish's `tests/checks/string.fish`: a pattern that does not compile is
    /// refused with PCRE2's reason and a mark under the place it stopped,
    /// `(*UTF)` among them; a character two cells wide before that place
    /// moves the mark by two.
    #[test]
    fn a_pattern_that_does_not_compile_is_refused_with_its_place() {
        let answer = string_with(&["match", "-r", "[", "a"]);
        assert_eq!(
            (answer.status, answer.error.as_str()),
            (
                STATUS_INVALID_ARGS,
                "string match: Regular expression compile error: missing terminating ] for \
                 character class\nstring match: [\nstring match: ^\n"
            )
        );
        let directive = string_with(&["match", "-r", "(*UTF).*", "aaa"]);
        assert_eq!(
            directive.error,
            "string match: Regular expression compile error: using UTF is disabled by the \
             application\nstring match: (*UTF).*\nstring match:      ^\n"
        );
        let wide = string_with(&["match", "-r", "\u{4e2d}[", "a"]);
        assert!(
            wide.error
                .ends_with("string match: \u{4e2d}[\nstring match:   ^\n"),
            "{wide:?}"
        );
    }

    /// Verifies: REQ-SHELL-148. Technique: fault-injection. Oracle: specification.
    /// PCRE2's refusal to finish a match (its match limit, pcre2api(3))
    /// leaves the input unmatched and the subcommand going.
    #[test]
    fn a_match_pcre2_gives_up_on_counts_as_none() {
        let input = format!("{}b", "a".repeat(40));
        let answer = string_with(&["match", "-r", "(a+)+$", &input]);
        assert_eq!(
            (answer.status, answer.output.as_str()),
            (STATUS_CMD_ERROR, "")
        );
    }

    /// Verifies: REQ-SHELL-147. Technique: partition. Oracle: specification.
    /// fish's `doc_src/language.rst` (the feature qmark-noglob): with it `?`
    /// is a literal character in a pattern.
    #[test]
    fn with_qmark_noglob_a_question_mark_is_literal() {
        with_overridden_feature(FeatureFlag::QuestionMarkNoGlob, true, || {
            each_holds(&[
                (&["match", "a*b?c", "axxb?c"], STATUS_CMD_OK, "axxb?c\n"),
                (&["match", "*?", "a"], STATUS_CMD_ERROR, ""),
                (&["match", "*?", "ab"], STATUS_CMD_ERROR, ""),
                (&["match", "?*", "a"], STATUS_CMD_ERROR, ""),
                (&["match", "?*", "ab"], STATUS_CMD_ERROR, ""),
                (&["match", "a*\\?", "abc?"], STATUS_CMD_ERROR, ""),
                (&["match", "?", "?"], STATUS_CMD_OK, "?\n"),
                (&["match", "a??b", "axxb"], STATUS_CMD_ERROR, ""),
                (&["match", "a??b", "a??b"], STATUS_CMD_OK, "a??b\n"),
                (&["match", "-i", "a??B", "axxb"], STATUS_CMD_ERROR, ""),
                (&["match", "-i", "a??b", "A??b"], STATUS_CMD_OK, "A??b\n"),
                (&["match", "a*\\?", "abc\\?"], STATUS_CMD_OK, "abc\\?\n"),
                (&["match", "?", ""], STATUS_CMD_ERROR, ""),
                (&["match", "?", "ab"], STATUS_CMD_ERROR, ""),
                (&["match", "??", "a"], STATUS_CMD_ERROR, ""),
                (&["match", "?a", "a"], STATUS_CMD_ERROR, ""),
                (&["match", "a?", "a"], STATUS_CMD_ERROR, ""),
                (&["match", "a??B", "axxb"], STATUS_CMD_ERROR, ""),
            ]);
        });
    }

    /// Verifies: REQ-SHELL-147. Technique: partition. Oracle: specification.
    /// fish's `doc_src/language.rst`: without the feature qmark-noglob `?`
    /// matches any one character.
    #[test]
    fn without_qmark_noglob_a_question_mark_is_any_character() {
        with_overridden_feature(FeatureFlag::QuestionMarkNoGlob, false, || {
            each_holds(&[
                (&["match", "a*b?c", "axxbyc"], STATUS_CMD_OK, "axxbyc\n"),
                (&["match", "*?", "a"], STATUS_CMD_OK, "a\n"),
                (&["match", "*?", "ab"], STATUS_CMD_OK, "ab\n"),
                (&["match", "?*", "a"], STATUS_CMD_OK, "a\n"),
                (&["match", "?*", "ab"], STATUS_CMD_OK, "ab\n"),
                (&["match", "a*\\?", "abc?"], STATUS_CMD_OK, "abc?\n"),
                (&["match", "?", ""], STATUS_CMD_ERROR, ""),
                (&["match", "?", "ab"], STATUS_CMD_ERROR, ""),
                (&["match", "??", "a"], STATUS_CMD_ERROR, ""),
                (&["match", "?a", "a"], STATUS_CMD_ERROR, ""),
                (&["match", "a?", "a"], STATUS_CMD_ERROR, ""),
                (&["match", "a??B", "axxb"], STATUS_CMD_ERROR, ""),
            ]);
        });
    }
}
