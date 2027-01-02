// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/string.rs`,
//! `src/builtins/string/test_helpers.rs`; its names by atomos's rules, its
//! fault mark aligned, its negative width mended, its items documented and its
//! test helpers in its tests.
//!
//! The `string` builtin: its subcommands, each a module of its own, and
//! what they share -- the reading of a subcommand's options and arguments,
//! how a refused option or pattern is said, and the visible width of a
//! line that may hold the terminal's escape sequences.

mod collect;
mod escape;
mod join;
mod length;
mod r#match;
mod pad;
mod repeat;
mod replace;
mod shorten;
mod split;
mod sub;
mod transform;
mod trim;
mod unescape;

use atomos_aosh_fallback::fish_wcwidth;
use atomos_aosh_wcstringutil::fish_wcwidth_visible;

use super::prelude::*;
use crate::screen::escape_code_length;
use crate::{error_format, error_text};

/// One subcommand of `string`: its options, how each is taken, what it
/// takes besides them, and what it does with its inputs.
trait StringSubCommand<'args> {
    /// The options of one letter, as wgetopt reads them.
    const SHORT_OPTIONS: &'static wstr;
    /// The long options, each with the letter it stands for.
    const LONG_OPTIONS: &'static [WOption<'static>];

    /// Takes the option `option` and its argument `argument`, which
    /// wgetopt gives exactly where the option is declared to take one.
    fn parse_opt(
        &mut self,
        option: char,
        argument: Option<&'args wstr>,
    ) -> Result<(), OptionRefused<'_>>;

    /// Reads the options of `args`, its first the subcommand's name, and
    /// returns the index of the first argument after them; a refused option
    /// is said on standard error.
    fn parse_opts(
        &mut self,
        args: &mut [&'args wstr],
        parser: &mut Parser,
        streams: &mut IoStreams,
    ) -> Result<usize, ErrorCode> {
        let cmd = L!("string");
        let subcmd = args[0];
        let mut args_read = Vec::with_capacity(args.len());
        args_read.extend_from_slice(args);

        let mut w = WGetopter::new(Self::SHORT_OPTIONS, Self::LONG_OPTIONS, args);
        while let Some(option) = w.next_opt() {
            match option {
                ':' => {
                    builtin_missing_argument(
                        parser,
                        streams,
                        cmd,
                        Some(subcmd),
                        args_read[w.wopt_index - 1],
                        false,
                    );
                    return Err(STATUS_INVALID_ARGS);
                }
                ';' => {
                    error_format!(Error::UNEXP_OPT_ARG, args_read[w.wopt_index - 1])
                        .subcmd(cmd, subcmd)
                        .finish(streams);
                    return Err(STATUS_INVALID_ARGS);
                }
                '?' => {
                    error_format!(Error::UNKNOWN_OPT, args_read[w.wopt_index - 1])
                        .subcmd(cmd, subcmd)
                        .full_trailer(parser)
                        .finish(streams);
                    return Err(STATUS_INVALID_ARGS);
                }
                option => {
                    if let Err(refused) = self.parse_opt(option, w.woptarg) {
                        refused.print_error(&args_read, streams, w.wopt_index);
                        return Err(STATUS_INVALID_ARGS);
                    }
                }
            }
        }

        Ok(w.wopt_index)
    }

    /// The integer `arg` says, or its refusal.
    fn parse_arg_number<'refusal>(arg: &wstr) -> Result<i64, OptionRefused<'refusal>> {
        let number = fish_wcstol(arg).map_err(|_| error_format!(Error::NOT_NUMBER, arg))?;
        Ok(number)
    }

    /// Takes the positional arguments a subcommand needs before its inputs
    /// -- a separator, a pattern -- from `_args` at `_optind`; a subcommand
    /// that needs none takes nothing.
    fn take_args(
        &mut self,
        _optind: &mut usize,
        _args: &[&'args wstr],
        _streams: &mut IoStreams,
    ) -> Result<(), ErrorCode> {
        Ok(())
    }

    /// Does the subcommand's work on its inputs.
    fn handle(
        &mut self,
        parser: &mut Parser,
        streams: &mut IoStreams,
        optind: &mut usize,
        args: &[&'args wstr],
    ) -> Result<(), ErrorCode>;

    /// Runs the subcommand over `args`, the whole command line of `string`.
    fn run(
        &mut self,
        parser: &mut Parser,
        streams: &mut IoStreams,
        args: &mut [&'args wstr],
    ) -> BuiltinResult {
        self.run_impl(parser, streams, args).map(|()| SUCCESS)
    }

    /// [`Self::run`]'s work: help, options, positional arguments, the
    /// refusal of arguments beside a redirected standard input, then the
    /// subcommand's own.
    fn run_impl(
        &mut self,
        parser: &mut Parser,
        streams: &mut IoStreams,
        args: &mut [&'args wstr],
    ) -> Result<(), ErrorCode> {
        if args.len() >= 3 && (args[2] == "-h" || args[2] == "--help") {
            let string_dash_subcmd = WString::from(args[0]) + L!("-") + args[1];
            builtin_print_help(parser, streams, &string_dash_subcmd);
            return Ok(());
        }

        let args = &mut args[1..];

        let mut optind = self.parse_opts(args, parser, streams)?;

        self.take_args(&mut optind, args, streams)?;

        if streams.stdin_is_directly_redirected && args.len() > optind {
            error_text!(Error::TOO_MANY_ARGUMENTS)
                .subcmd(L!("string"), args[0])
                .finish(streams);
            return Err(STATUS_INVALID_ARGS);
        }

        self.handle(parser, streams, &mut optind, args)
    }
}

/// Why an option of a subcommand was refused.
enum OptionRefused<'a> {
    /// Its argument is no value it takes, said by the error.
    InvalidArgs(Error<'a>),
    /// The subcommand declares the option but does not take it: its options
    /// and its `parse_opt` disagree, which is a defect of the subcommand.
    UnknownOption,
}

/// Why a pattern of `match` or `replace` cannot be used.
enum PatternRefused {
    /// The regular expression does not compile.
    Compile {
        /// The pattern as written.
        pattern: WString,
        /// PCRE2's refusal.
        error: atomos_aosh_pcre2::Error,
    },
    /// A named group would set a read-only variable.
    InvalidCaptureGroupName {
        /// The group's name.
        name: WString,
    },
    /// The replacement holds an escape that is none.
    InvalidEscape {
        /// The replacement as written.
        replacement: WString,
    },
}

impl PatternRefused {
    /// Says the refusal on standard error, as the subcommand `args[0]`.
    fn print_error(&self, args: &[&wstr], streams: &mut IoStreams) {
        let cmd = L!("string");
        let subcmd = args[0];
        match self {
            Self::Compile { pattern, error } => {
                // The mark stands under the place PCRE2 stopped at, each
                // character before it taking the cells a terminal gives it.
                let before = error.offset().unwrap_or(0).saturating_sub(1);
                let column: usize = pattern
                    .chars()
                    .take(before)
                    .map(|character| fish_wcwidth(character).unwrap_or(0))
                    .sum();
                let mut marker: WString = " ".repeat(column).into();
                marker.push('^');
                // Each line said as the subcommand says it, without the line
                // end its saying ends in, which the line after it brings.
                let line = |text: &wstr| {
                    let mut said = Error::new(text.to_owned()).subcmd(cmd, subcmd).said();
                    said.pop();
                    said
                };

                error_format!(Error::REGEX_COMPILE, error.error_message())
                    .append_to_message('\n')
                    .append_to_message(&line(pattern))
                    .append_to_message('\n')
                    .append_to_message(&line(&marker))
                    .subcmd(cmd, subcmd)
                    .finish(streams);
            }
            Self::InvalidCaptureGroupName { name } => {
                error_format!(
                    "Modification of read-only variable \"%s\" is not allowed",
                    name
                )
                .finish(streams);
            }
            Self::InvalidEscape { replacement } => {
                error_format!("Invalid escape sequence in pattern \"%s\"", replacement)
                    .subcmd(cmd, subcmd)
                    .finish(streams);
            }
        }
    }
}

impl<'a> From<Error<'a>> for OptionRefused<'a> {
    fn from(error: Error<'a>) -> Self {
        OptionRefused::InvalidArgs(error)
    }
}

impl OptionRefused<'_> {
    /// Says the refusal on standard error, as the subcommand `args[0]`
    /// whose option ends before `optind`.
    fn print_error(self, args: &[&wstr], streams: &mut IoStreams, optind: usize) {
        let cmd = L!("string");
        let subcmd = args[0];
        match self {
            Self::InvalidArgs(error) => {
                error.subcmd(cmd, subcmd).finish(streams);
            }
            Self::UnknownOption => {
                unreachable!(
                    "the options of 'string {subcmd}' declare '{}', which its parse_opt does not take",
                    args[optind - 1]
                )
            }
        }
    }
}

/// The side a subcommand works from.
#[derive(Clone, Copy, PartialEq, Default)]
enum Direction {
    /// From the start of the text.
    #[default]
    Left,
    /// From its end.
    Right,
}

/// The width `ins` takes on a terminal from `start_pos` on, its escape
/// sequences taking none and a backspace taking one back but never past
/// the line's start.
fn width_without_escapes(ins: &wstr, start_pos: usize) -> usize {
    let mut width: isize = 0;
    for c in ins[start_pos..].chars() {
        let w = fish_wcwidth_visible(c);
        // We assume that this string is on its own line,
        // in which case a backslash can't bring us below 0.
        if w > 0 || width > 0 {
            width += w;
        }
    }
    // ANSI escape sequences like \e\[31m contain printable characters. Subtract their width
    // because they are not rendered.
    let mut pos = start_pos;
    while let Some(escape_position) = ins.slice_from(pos).find_char('\x1B') {
        pos += escape_position;
        if let Some(len) = escape_code_length(ins.slice_from(pos)) {
            let sub = &ins[pos..pos + len];
            for c in sub.chars() {
                width -= fish_wcwidth_visible(c);
            }
            // Move us forward behind the escape code,
            // it might include a second escape!
            // E.g. SGR0 ("reset") is \e\(B\e\[m in xterm.
            pos += len - 1;
        } else {
            pos += 1;
        }
    }
    // Backspaces after an escape sequence may have taken back the columns
    // its characters were counted for, which the subtraction above takes
    // again: such a line is nought columns wide, never less.
    usize::try_from(width).unwrap_or_default()
}

/// Empirically determined.
/// This is probably down to some pipe buffer or some such,
/// but too small means we need to call `read(2)` and bytes2wcstring a lot.
const STRING_CHUNK_SIZE: usize = 1024;

/// The inputs of a subcommand: `args` from `argidx` on, or standard input
/// where it is redirected.
fn arguments<'iter, 'args>(
    args: &'iter [&'args wstr],
    argidx: &'iter mut usize,
    streams: &mut IoStreams,
) -> Arguments<'args, 'iter> {
    Arguments::new(args, argidx, streams, STRING_CHUNK_SIZE)
}

/// The `string` builtin, for manipulating strings: runs the subcommand
/// `args[1]` names.
///
/// # Errors
///
/// `STATUS_INVALID_ARGS` where no subcommand or an unknown one is named, or
/// the subcommand refuses its options or arguments; otherwise the
/// subcommand's own status, `STATUS_CMD_ERROR` where it did nothing.
pub fn string(parser: &mut Parser, streams: &mut IoStreams, args: &mut [&wstr]) -> BuiltinResult {
    let cmd = args[0];

    if args.len() <= 1 {
        error_text!(Error::MISSING_SUBCMD)
            .cmd(cmd)
            .full_trailer(parser)
            .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    }

    if args[1] == "-h" || args[1] == "--help" {
        builtin_print_help(parser, streams, cmd);
        return Ok(SUCCESS);
    }

    let subcmd_name = args[1];

    match subcmd_name.to_string().as_str() {
        "collect" => collect::Collect::default().run(parser, streams, args),
        "escape" => escape::Escape::default().run(parser, streams, args),
        "join" => join::Join::default().run(parser, streams, args),
        "join0" => {
            let mut join = join::Join::default();
            join.is_join0 = true;
            join.run(parser, streams, args)
        }
        "length" => length::Length::default().run(parser, streams, args),
        "lower" => transform::Transform {
            quiet: false,
            func: wstr::to_lowercase,
        }
        .run(parser, streams, args),
        "match" => r#match::Match::default().run(parser, streams, args),
        "pad" => pad::Pad::default().run(parser, streams, args),
        "repeat" => repeat::Repeat::default().run(parser, streams, args),
        "replace" => replace::Replace::default().run(parser, streams, args),
        "shorten" => shorten::Shorten::default().run(parser, streams, args),
        "split" => split::Split::default().run(parser, streams, args),
        "split0" => {
            let mut split = split::Split::default();
            split.is_split0 = true;
            split.run(parser, streams, args)
        }
        "sub" => sub::Sub::default().run(parser, streams, args),
        "trim" => trim::Trim::default().run(parser, streams, args),
        "unescape" => unescape::Unescape::default().run(parser, streams, args),
        "upper" => transform::Transform {
            quiet: false,
            func: wstr::to_uppercase,
        }
        .run(parser, streams, args),
        _ => {
            error_format!(Error::INVALID_SUBCMD)
                .subcmd(cmd, subcmd_name)
                .full_trailer(parser)
                .finish(streams);
            Err(STATUS_INVALID_ARGS)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::c_int;

    use super::{
        OptionRefused, StringSubCommand, collect, escape, join, length, r#match, pad, repeat,
        replace, shorten, split, string, sub, transform, trim, unescape, width_without_escapes,
    };
    use crate::builtins::prelude::*;
    use crate::builtins::shared::tests::{Answer, run, script};

    /// `string` run with `arguments` after its name.
    pub(super) fn string_with(arguments: &[&str]) -> Answer {
        let whole: Vec<&str> = std::iter::once("string")
            .chain(arguments.iter().copied())
            .collect();
        run(string, &whole)
    }

    /// Each case -- the arguments after `string`, the status, the standard
    /// output -- holds.
    pub(super) fn each_holds(cases: &[(&[&str], c_int, &str)]) {
        for (arguments, status, output) in cases {
            let answer = string_with(arguments);
            assert_eq!(
                (answer.status, answer.output.as_str()),
                (*status, *output),
                "string {arguments:?}, which said {:?} on standard error",
                answer.error
            );
        }
    }

    /// Verifies: REQ-SHELL-141. Technique: partition. Oracle: specification.
    /// fish's `doc_src/cmds/string.rst` and `tests/checks/string.fish`: a
    /// missing or unknown subcommand is refused with status 2.
    #[test]
    fn a_missing_or_unknown_subcommand_is_refused_with_its_name() {
        let missing = run(string, &["string"]);
        assert_eq!(missing.status, STATUS_INVALID_ARGS);
        assert!(
            missing.error.starts_with("string: missing subcommand\n"),
            "{missing:?}"
        );
        let unknown = string_with(&["abc"]);
        assert_eq!(unknown.status, STATUS_INVALID_ARGS);
        assert!(
            unknown
                .error
                .starts_with("string abc: invalid subcommand\n"),
            "{unknown:?}"
        );
    }

    /// Verifies: REQ-SHELL-141. Technique: partition. Oracle: specification.
    /// fish's `doc_src/cmds/string.rst`: `-h` and `--help` ask for the help of
    /// `string` and of each subcommand, and the request succeeds.
    #[test]
    fn help_is_asked_of_string_and_of_each_subcommand() {
        for arguments in [
            &["-h"][..],
            &["--help"],
            &["escape", "-h"],
            &["upper", "--help"],
        ] {
            assert_eq!(
                string_with(arguments).status,
                STATUS_CMD_OK,
                "{arguments:?}"
            );
        }
    }

    /// Verifies: REQ-SHELL-141. Technique: partition. Oracle: specification.
    /// fish's `tests/checks/string.fish`: an option a subcommand does not
    /// know, one missing its argument and one given an argument it does not
    /// take are refused with status 2, each said on standard error.
    #[test]
    fn a_refused_option_is_said_with_status_two() {
        let unknown = string_with(&["repeat", "-l"]);
        assert_eq!(unknown.status, STATUS_INVALID_ARGS);
        assert!(
            unknown
                .error
                .starts_with("string repeat: -l: unknown option\n"),
            "{unknown:?}"
        );
        let missing = string_with(&["repeat", "-n"]);
        assert_eq!(missing.status, STATUS_INVALID_ARGS);
        assert!(
            missing
                .error
                .starts_with("string repeat: -n: option requires an argument\n"),
            "{missing:?}"
        );
        let unexpected = string_with(&["escape", "--no-quoted=yes"]);
        assert_eq!(unexpected.status, STATUS_INVALID_ARGS);
        assert_eq!(
            unexpected.error,
            "string escape: --no-quoted=yes: option does not take an argument\n"
        );
    }

    /// Verifies: REQ-SHELL-141. Technique: partition. Oracle: specification.
    /// fish's `doc_src/cmds/string.rst`: "It is an error to supply STRING
    /// arguments on the command line and on standard input."
    #[test]
    fn arguments_beside_a_redirected_standard_input_are_refused() {
        let answer = script("string repeat -n2 x < $input", Some("abc\n"));
        assert_eq!(answer.status, STATUS_INVALID_ARGS);
        assert!(
            answer
                .error
                .starts_with("string repeat: too many arguments\n"),
            "{answer:?}"
        );
        let piped = script("printf 'a\\nb\\n' | string upper", None);
        assert_eq!(
            (piped.status, piped.output.as_str()),
            (STATUS_CMD_OK, "A\nB\n")
        );
    }

    /// A subcommand whose options declare `x` but whose `parse_opt` does not
    /// take it: the defect the refusal `UnknownOption` stands for.
    #[derive(Default)]
    struct Undeclared;

    impl StringSubCommand<'_> for Undeclared {
        const SHORT_OPTIONS: &'static wstr = L!("x");
        const LONG_OPTIONS: &'static [WOption<'static>] = &[];

        fn parse_opt(
            &mut self,
            _option: char,
            _argument: Option<&wstr>,
        ) -> Result<(), OptionRefused<'_>> {
            Err(OptionRefused::UnknownOption)
        }

        fn handle(
            &mut self,
            _parser: &mut Parser,
            _streams: &mut IoStreams,
            _optind: &mut usize,
            _args: &[&wstr],
        ) -> Result<(), ErrorCode> {
            Ok(())
        }
    }

    /// Verifies: REQ-SHELL-141. Technique: fault-injection. Oracle: specification.
    /// The subcommand's options and its `parse_opt` disagreeing is a defect
    /// of the Shell, stopped where it is found and named.
    #[test]
    #[should_panic(expected = "the options of 'string undeclared' declare '-x'")]
    fn a_subcommand_that_does_not_take_an_option_it_declares_stops() {
        let _ = run(
            |parser, streams, args| Undeclared.run(parser, streams, args),
            &["string", "undeclared", "-x"],
        );
    }

    /// Verifies: REQ-SHELL-141. Technique: partition. Oracle: specification.
    /// A subcommand that declares no options and takes no arguments runs to
    /// its work and ends with its status.
    #[test]
    fn a_subcommand_without_options_or_arguments_runs_its_work() {
        let answer = run(
            |parser, streams, args| Undeclared.run(parser, streams, args),
            &["string", "undeclared"],
        );
        assert_eq!((answer.status, answer.output.as_str()), (STATUS_CMD_OK, ""));
    }

    /// Whether `refused` is the refusal of an option a subcommand does not
    /// take.
    fn is_unknown(refused: &Result<(), OptionRefused<'_>>) -> bool {
        matches!(refused, Err(OptionRefused::UnknownOption))
    }

    /// Verifies: REQ-SHELL-141. Technique: fault-injection. Oracle: specification.
    /// Each subcommand's `parse_opt` refuses, as the defect
    /// `UnknownOption`, an option its options do not declare and a declared
    /// one wgetopt gave without its required argument.
    #[test]
    fn every_subcommand_refuses_an_option_it_does_not_declare() {
        let undeclared = '!';
        let mut lower = transform::Transform {
            quiet: false,
            func: wstr::to_lowercase,
        };
        let refused = [
            is_unknown(&collect::Collect::default().parse_opt(undeclared, None)),
            is_unknown(&escape::Escape::default().parse_opt(NON_OPTION_CHAR, None)),
            is_unknown(&join::Join::default().parse_opt(undeclared, None)),
            is_unknown(&length::Length::default().parse_opt(undeclared, None)),
            is_unknown(&r#match::Match::default().parse_opt('m', None)),
            is_unknown(&pad::Pad::default().parse_opt('c', None)),
            is_unknown(&repeat::Repeat::default().parse_opt('n', None)),
            is_unknown(&replace::Replace::default().parse_opt('m', None)),
            is_unknown(&shorten::Shorten::default().parse_opt('c', None)),
            is_unknown(&split::Split::default().parse_opt('f', None)),
            is_unknown(&sub::Sub::default().parse_opt('l', None)),
            is_unknown(&lower.parse_opt(undeclared, None)),
            is_unknown(&trim::Trim::default().parse_opt('c', None)),
            is_unknown(&unescape::Unescape::default().parse_opt(NON_OPTION_CHAR, None)),
        ];
        assert_eq!(refused, [true; 14]);
    }

    /// Verifies: REQ-SHELL-145. Technique: boundary. Oracle: specification.
    /// fish's `doc_src/cmds/string-length.rst` ("--visible ... escape
    /// sequences"): an escape sequence takes no column, a backspace takes
    /// one back, never past the line's start.
    #[test]
    fn a_line_s_visible_width_leaves_out_its_escape_sequences() {
        assert_eq!(width_without_escapes(L!("abc"), 0), 3);
        assert_eq!(width_without_escapes(L!("abc"), 1), 2);
        assert_eq!(width_without_escapes(L!("\x1b[31mab\x1b[0m"), 0), 2);
        assert_eq!(width_without_escapes(L!("a\x1b"), 0), 1);
        assert_eq!(width_without_escapes(L!("ab\x08"), 0), 1);
        assert_eq!(width_without_escapes(L!("\x08\x08a"), 0), 1);
        assert_eq!(width_without_escapes(L!("\x1b[31m\x08\x08\x08\x08"), 0), 0);
    }
}
