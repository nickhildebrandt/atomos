// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/shared/error.rs`; the message
//! catalogue's look-up cut, English only; the help a person is sent to is
//! the command's `--help`, or `help NAME` where it takes `--help` as data;
//! its names by atomos's rules, its items documented and tests added.
//!
//! The error a builtin reports: its message, the command and subcommand
//! it is said for, and the trailers a person may be shown -- where in the
//! script it happened and the command's `--help` to read -- with the texts
//! the builtins share. A module of its own, since every builtin reports
//! through it.

use std::borrow::Cow;

use atomos_aosh_widestring::wstr;

use crate::io::{IoStreams, OutputStream, StringOutputStream};
use crate::parser::Parser;
use crate::prelude::*;

/// An [`Error`] whose message is a `printf` format and its arguments, as
/// [`sprintf!`](crate::sprintf) takes them: `error_format!("%s: invalid
/// scale", argument)`.
#[macro_export]
macro_rules! error_format {
    (
        $format:expr // the format, a literal or a wide string
        $(, $argument:expr)* // its arguments
        $(,)?
    ) => {
        $crate::builtins::Error::new($crate::sprintf!($format, $($argument),*))
    };
}

/// An [`Error`] whose message is a string literal, made a static wide
/// string, or a wide string as it is: `error_text!("too many arguments")`.
#[macro_export]
macro_rules! error_text {
    (
        $text:literal
        $(,)?
    ) => {
        $crate::builtins::Error::new(std::borrow::Cow::Borrowed(atomos_aosh_widestring::L!(
            $text
        )))
    };
    (
        $text:expr // a wide string
        $(,)?
    ) => {
        $crate::builtins::Error::new(std::borrow::Cow::Borrowed($text))
    };
}

/// A builtin's error, said by [`Error::finish`] to its standard error as
/// `<command>[ <subcommand>]: <message>`, then the script's line where
/// [`Error::stacktrace`] gave the parser, and the `--help` hint where
/// [`Error::hint`] asked for it.
pub struct Error<'a> {
    /// What went wrong.
    message: Cow<'a, wstr>,
    /// The builtin it is said for.
    command: Option<&'a wstr>,
    /// The builtin's subcommand it is said for.
    subcommand: Option<&'a wstr>,
    /// The parser whose current line is said after the message.
    parser: Option<&'a Parser>,
    /// Whether the command's `--help` is named after it.
    hint: bool,
}

impl std::fmt::Debug for Error<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Error")
            .field("message", &self.message)
            .field("command", &self.command)
            .field("subcommand", &self.subcommand)
            .field("stacktrace", &self.parser.is_some())
            .field("hint", &self.hint)
            .finish()
    }
}

impl<'a> Error<'a> {
    /// An option that takes an argument was given none: `%s` the option.
    pub const MISSING_OPT_ARG: &wstr = L!("%s: option requires an argument");

    /// An option that takes no argument was given one: `%s` the option.
    pub const UNEXP_OPT_ARG: &wstr = L!("%s: option does not take an argument");

    /// No page of help is compiled in for a command: `%s` the command.
    pub const MISSING_HELP: &wstr = L!("no help for '%s'");

    /// More than one scope was given to `set` or `read`.
    pub const MULTIPLE_SCOPES: &wstr =
        L!("scope can be only one of: universal function global local");

    /// Both `--export` and `--unexport` were given to `set` or `read`.
    pub const EXPORT_UNEXPORT: &wstr = L!("cannot both export and unexport");

    /// Both `--path` and `--unpath` were given to `set` or `read`.
    pub const PATH_UNPATH: &wstr = L!("cannot both path and unpath");

    /// An option the builtin does not know: `%s` the option.
    pub const UNKNOWN_OPT: &wstr = L!("%s: unknown option");

    /// A bind mode's name that is no name: `%s` the name, with what a name
    /// is said beside it, since no page of a command says it.
    pub const BIND_MODE: &wstr =
        L!("%s: invalid mode name: a name holds only letters, digits and underscores");

    /// More arguments than the builtin takes.
    pub const TOO_MANY_ARGUMENTS: &wstr = L!("too many arguments");

    /// An argument that should be an integer and is none: `%s` the argument.
    pub const NOT_NUMBER: &wstr = L!("%s: invalid integer");

    /// A builtin that needs a subcommand was given none.
    pub const MISSING_SUBCMD: &wstr = L!("missing subcommand");

    /// A builtin was given a subcommand it does not have.
    pub const INVALID_SUBCMD: &wstr = L!("invalid subcommand");

    /// A subcommand was given a subcommand it does not have: `%s` the one
    /// given.
    pub const INVALID_SUBSUBCMD: &wstr = L!("%s: invalid subcommand");

    /// An argument the builtin needs is missing.
    pub const MISSING_ARG: &wstr = L!("missing argument");

    /// A count of arguments other than the one taken: `%d` the count
    /// taken, `%d` the count given.
    pub const UNEXP_ARG_COUNT: &wstr = L!("expected %d arguments; got %d");

    /// [`Error::UNEXP_ARG_COUNT`] said of a part: `%s` the part.
    pub const UNPEXP_ARG_COUNT_WITH_CTX: &wstr = L!("%s: expected %d arguments; got %d");

    /// Fewer arguments than the least taken: `%d` the least, `%d` given.
    pub const MIN_ARG_COUNT: &wstr = L!("expected >= %d arguments; got %d");

    /// More arguments than the most taken: `%d` the most, `%d` given.
    pub const MAX_ARG_COUNT: &wstr = L!("expected <= %d arguments; got %d");

    /// A variable's name that is no name: `%s` the name, with what a name
    /// is said beside it, since no page of a command says it.
    pub const INVALID_VARNAME: &wstr =
        L!("%s: invalid variable name: a name holds only letters, digits and underscores");

    /// Options that cannot be given together.
    pub const INVALID_OPT_COMBO: &wstr = L!("invalid option combination");

    /// [`Error::INVALID_OPT_COMBO`] with the reason: `%s` the reason.
    pub const INVALID_OPT_COMBO_WITH_CTX: &wstr = L!("invalid option combination, %s");

    /// Two options that exclude each other: `%s` and `%s` the two.
    pub const COMBO_EXCLUSIVE: &wstr = L!("%s %s: options cannot be used together");

    /// A regular expression PCRE2 refused: `%s` its reason.
    pub const REGEX_COMPILE: &wstr = L!("Regular expression compile error: %s");

    /// No job a job control builtin could act on.
    pub const NO_SUITABLE_JOBS: &wstr = L!("There are no suitable jobs");

    /// No job of the number given: `%d` the number.
    pub const COULD_NOT_FIND_JOB: &wstr = L!("Could not find job '%d'");

    /// The standard input to read from is closed.
    pub const STDIN_CLOSED: &wstr = L!("stdin is closed");

    /// A `--max-matches` that is no count: `%s` the value.
    pub const INVALID_MAX_MATCHES: &wstr = L!("Invalid max matches value '%s'");

    /// A `--max` that is no count: `%s` the value.
    pub const INVALID_MAX_VALUE: &wstr = L!("Invalid max value '%s'");

    /// An error saying `message`, for no command yet.
    #[must_use]
    pub fn new(message: impl Into<Cow<'a, wstr>>) -> Self {
        Error {
            message: message.into(),
            command: None,
            subcommand: None,
            parser: None,
            hint: false,
        }
    }

    /// The error said for the builtin `command`.
    #[must_use]
    pub fn cmd(mut self, command: &'a wstr) -> Self {
        self.command = Some(command);
        self
    }

    /// The error said for the subcommand `subcommand` of `command`.
    #[must_use]
    pub fn subcmd(mut self, command: &'a wstr, subcommand: &'a wstr) -> Self {
        self.command = Some(command);
        self.subcommand = Some(subcommand);
        self
    }

    /// The error followed by the script's line `parser` is at.
    #[must_use]
    pub fn stacktrace(mut self, parser: &'a Parser) -> Self {
        self.parser = Some(parser);
        self
    }

    /// The error followed by the command's `--help` to read.
    #[must_use]
    pub fn hint(mut self) -> Self {
        self.hint = true;
        self
    }

    /// The error followed by both the script's line and the `--help` hint.
    #[must_use]
    pub fn full_trailer(self, parser: &'a Parser) -> Self {
        self.stacktrace(parser).hint()
    }

    /// The error with `appended` after its message.
    #[must_use]
    pub fn append_to_message(mut self, appended: impl IntoCharIter) -> Self {
        self.append_assign_to_message(appended);
        self
    }

    /// Appends `appended` to the message.
    pub fn append_assign_to_message(&mut self, appended: impl IntoCharIter) {
        let message = self.message.to_mut();
        if !appended.extend_wstring(message) {
            message.extend(appended.chars());
        }
    }

    /// Says the error on the builtin's standard error.
    pub fn finish(self, streams: &mut IoStreams) {
        self.write_to(streams.error);
    }

    /// The error as it would be said.
    #[must_use]
    pub fn said(&self) -> WString {
        let mut output = OutputStream::String(StringOutputStream::new());
        self.write_to(&mut output);
        output.take()
    }

    /// Says the error on `output`: the message, the script's line and the
    /// hint, each where asked for.
    pub fn write_to(&self, output: &mut OutputStream) {
        self.write_message(output);
        self.write_stacktrace(output);
        self.write_hint(output);
    }

    /// Says the message, after the command and subcommand where given.
    fn write_message(&self, output: &mut OutputStream) {
        let line: &wstr = match (self.command, self.subcommand) {
            (None, _) => &self.message,
            (Some(command), None) => &sprintf!("%s: %s", command, &self.message),
            (Some(command), Some(subcommand)) => {
                &sprintf!("%s %s: %s", command, subcommand, &self.message)
            }
        };
        output.appendln(line);
    }

    /// Says the script's line the parser is at, after a blank line, where
    /// a parser was given and it is at one.
    fn write_stacktrace(&self, output: &mut OutputStream) {
        let Some(parser) = self.parser else {
            return;
        };
        let stacktrace = parser.current_line();
        if !stacktrace.is_empty() {
            output.append('\n');
            output.appendln(&stacktrace);
        }
    }

    /// Names the command's `--help`, where asked and a command is given.
    fn write_hint(&self, output: &mut OutputStream) {
        let (true, Some(command)) = (self.hint, self.command) else {
            return;
        };
        output.appendln(&super::help::hint(command));
    }
}

#[cfg(test)]
mod tests {
    use super::Error;
    use crate::io::{OutputStream, StringOutputStream};
    use crate::prelude::*;
    use crate::tests::prelude::*;

    /// Verifies: REQ-SHELL-235. Technique: decision-table. Oracle: specification.
    /// The forms of a builtin's error line fish's tests/checks print: the
    /// message alone, after `<command>: `, after `<command> <subcommand>: `.
    #[test]
    fn the_message_is_said_after_its_command_and_subcommand() {
        assert_eq!(error_text!("bare").said(), "bare\n");
        assert_eq!(
            error_format!("%s: invalid scale", "16")
                .cmd(L!("math"))
                .said(),
            "math: 16: invalid scale\n"
        );
        assert_eq!(
            error_text!(Error::INVALID_SUBCMD)
                .subcmd(L!("string"), L!("frobnicate"))
                .said(),
            "string frobnicate: invalid subcommand\n"
        );
        assert_eq!(
            Error::new(WString::from_str("owned")).cmd(L!("x")).said(),
            "x: owned\n"
        );
    }

    /// Verifies: REQ-SHELL-235, REQ-SHELL-477. Technique: decision-table. Oracle: specification.
    /// The hint names the command's `--help` only where a command is
    /// given; text appended joins the message.
    #[test]
    fn the_hint_names_the_command_s_help() {
        assert_eq!(
            error_text!("wrong").cmd(L!("path")).hint().said(),
            "path: wrong\n(Type 'path --help' for related documentation)\n"
        );
        assert_eq!(error_text!("wrong").hint().said(), "wrong\n");
        let mut error = error_text!("first").append_to_message(L!(", second"));
        error.append_assign_to_message(',');
        error.append_assign_to_message(" third".chars());
        assert_eq!(error.said(), "first, second, third\n");
    }

    /// Verifies: REQ-SHELL-235. Technique: partition. Oracle: specification.
    /// Where the parser is at no line, no script line follows the message,
    /// only the help hint; that the line follows where the parser is at
    /// one, the trailer test of `fg` in misc.rs holds.
    #[test]
    fn no_script_line_follows_where_the_parser_is_at_none() {
        let _serial = serial();
        test_init();
        let parser = TestParser::new();
        let mut output = OutputStream::String(StringOutputStream::new());
        error_text!("plain")
            .cmd(L!("test"))
            .full_trailer(&parser)
            .write_to(&mut output);
        assert_eq!(
            output.contents(),
            "test: plain\n(Type 'help test' for related documentation)\n"
        );
        let debugged = format!("{:?}", error_text!("shown").stacktrace(&parser));
        assert!(debugged.contains("stacktrace: true"), "{debugged}");
    }
}
