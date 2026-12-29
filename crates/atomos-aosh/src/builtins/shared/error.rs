// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
use std::borrow::Cow;

use crate::{
    io::{IoStreams, OutputStream, StringOutputStream},
    parser::Parser,
    prelude::*,
};

use atomos_aosh_widestring::wstr;

#[macro_export]
macro_rules! err_fmt {
    (
        $string:expr // format string (literal or wstr)
        $(, $args:expr)* // list of expressions
        $(,)?   // optional trailing comma
    ) => {
        $crate::builtins::Error::new(
            $crate::sprintf!($string, $($args),*).into()
        )
    };
}
pub use err_fmt;

#[macro_export]
macro_rules! err_str {
    (
        $string:literal
        $(,)?   // optional trailing comma
    ) => {
        $crate::builtins::Error::new(std::borrow::Cow::Borrowed(atomos_aosh_widestring::L!(
            $string
        )))
    };
    (
        $string:expr // wstr
        $(,)?   // optional trailing comma
    ) => {
        $crate::builtins::Error::new(std::borrow::Cow::Borrowed($string))
    };
}
pub use err_str;

/// Generate an `Error` from an owned string. This is typically
/// for error messages from external sources (e.g. C `strerror()`)
#[macro_export]
macro_rules! err_raw {
    (
        $string:expr // owned WString
    ) => {
        $crate::builtins::Error::new($string.into())
    };
}
pub use err_raw;

pub struct Error<'a> {
    msg: Cow<'a, wstr>,

    cmd: Option<&'a wstr>,
    subcmd: Option<&'a wstr>,
    parser: Option<&'a Parser>,
    hint: bool,
}

impl<'a> Error<'a> {
    /// Error message on missing argument.
    pub const MISSING_OPT_ARG: &wstr = L!("%s: option requires an argument");

    /// Error message on unexpected argument.
    pub const UNEXP_OPT_ARG: &wstr = L!("%s: option does not take an argument");

    /// Error message on missing man page.
    pub const MISSING_HELP: &wstr = L!(
        "missing man page\nDocumentation may not be installed.\n`help %s` will show an online version"
    );

    /// Error message on multiple scope levels for variables.
    pub const MULTIPLE_SCOPES: &wstr =
        L!("scope can be only one of: universal function global local");

    /// Error message for specifying both export and unexport to set/read.
    pub const EXPORT_UNEXPORT: &wstr = L!("cannot both export and unexport");

    /// Error message for specifying both path and unpath to set/read.
    pub const PATH_UNPATH: &wstr = L!("cannot both path and unpath");

    /// Error message for unknown switch.
    pub const UNKNOWN_OPT: &wstr = L!("%s: unknown option");

    /// Error message for invalid bind mode name.
    pub const BIND_MODE: &wstr = L!("%s: invalid mode name. See `help %s`");

    /// Error message when too many arguments are supplied to a builtin.
    pub const TOO_MANY_ARGUMENTS: &wstr = L!("too many arguments");

    /// Error message when integer expected
    pub const NOT_NUMBER: &wstr = L!("%s: invalid integer");

    /// Command that requires a subcommand was invoked without a recognized subcommand.
    pub const MISSING_SUBCMD: &wstr = L!("missing subcommand");

    pub const INVALID_SUBCMD: &wstr = L!("invalid subcommand");

    pub const INVALID_SUBSUBCMD: &wstr = L!("%s: invalid subcommand");

    /// Error messages for unexpected args.
    pub const MISSING_ARG: &wstr = L!("missing argument");

    pub const UNEXP_ARG_COUNT: &wstr = L!("expected %d arguments; got %d");

    pub const UNPEXP_ARG_COUNT_WITH_CTX: &wstr = L!("%s: expected %d arguments; got %d");

    pub const MIN_ARG_COUNT: &wstr = L!("expected >= %d arguments; got %d");

    pub const MAX_ARG_COUNT: &wstr = L!("expected <= %d arguments; got %d");

    /// Error message for invalid variable name.
    pub const INVALID_VARNAME: &wstr = L!("%s: invalid variable name. See `help %s`");

    /// Error message on invalid combination of options.
    pub const INVALID_OPT_COMBO: &wstr = L!("invalid option combination");

    pub const INVALID_OPT_COMBO_WITH_CTX: &wstr = L!("invalid option combination, %s");

    pub const COMBO_EXCLUSIVE: &wstr = L!("%s %s: options cannot be used together");

    pub const REGEX_COMPILE: &wstr = L!("Regular expression compile error: %s");

    pub const NO_SUITABLE_JOBS: &wstr = L!("There are no suitable jobs");

    pub const COULD_NOT_FIND_JOB: &wstr = L!("Could not find job '%d'");

    pub const STDIN_CLOSED: &wstr = L!("stdin is closed");

    pub const INVALID_MAX_MATCHES: &wstr = L!("Invalid max matches value '%s'");

    pub const INVALID_MAX_VALUE: &wstr = L!("Invalid max value '%s'");

    #[must_use]
    pub fn new(msg: Cow<'a, wstr>) -> Self {
        Error {
            msg,
            cmd: Default::default(),
            subcmd: Default::default(),
            parser: Default::default(),
            hint: Default::default(),
        }
    }

    #[must_use]
    pub fn cmd(mut self, cmd: &'a wstr) -> Self {
        self.cmd = Some(cmd);
        self
    }

    #[must_use]
    pub fn subcmd(mut self, cmd: &'a wstr, subcmd: &'a wstr) -> Self {
        self.cmd = Some(cmd);
        self.subcmd = Some(subcmd);
        self
    }

    #[must_use]
    pub fn stacktrace(mut self, parser: &'a Parser) -> Self {
        self.parser = Some(parser);
        self
    }

    #[must_use]
    pub fn hint(mut self) -> Self {
        self.hint = true;
        self
    }

    // Convenience function for both stacktrace and hint
    #[must_use]
    pub fn full_trailer(self, parser: &'a Parser) -> Self {
        self.stacktrace(parser).hint()
    }

    #[must_use]
    pub fn append_to_msg(mut self, append: impl IntoCharIter) -> Self {
        self.append_assign_to_msg(append);
        self
    }
    pub fn append_assign_to_msg(&mut self, append: impl IntoCharIter) {
        let s = self.msg.to_mut();
        if !append.extend_wstring(s) {
            s.extend(append.chars());
        }
    }
    pub fn finish(self, streams: &mut IoStreams) {
        self.write_to(streams.err);
    }

    pub fn to_string(&self) -> WString {
        let mut out = OutputStream::String(StringOutputStream::new());
        self.write_to(&mut out);
        out.take()
    }

    pub fn write_to(&self, output: &mut OutputStream) {
        self.write_msg(output);
        self.write_stacktrace(output);
        self.write_hint(output);
    }

    fn write_msg(&self, output: &mut OutputStream) {
        let str: &wstr = match (self.cmd, self.subcmd) {
            (None, _) => &self.msg,
            (Some(cmd), None) => &sprintf!("%s: %s", cmd, &self.msg),
            (Some(cmd), Some(subcmd)) => &sprintf!("%s %s: %s", cmd, subcmd, &self.msg),
        };
        output.appendln(str);
    }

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

    fn write_hint(&self, output: &mut OutputStream) {
        if !self.hint {
            return;
        }
        let Some(cmd) = self.cmd else {
            return;
        };

        output.appendln(&sprintf!("(Type 'help %s' for related documentation)", cmd));
    }
}
