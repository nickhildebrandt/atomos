// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/shared/misc.rs`; the message catalogue's
//! look-up cut, English only; the version line atomos-version's, the help
//! each builtin's page compiled in, its names by atomos's rules, its items
//! documented and tests added.
//!
//! What the builtins share beyond their errors: the table that finds a
//! builtin by its name and runs it, the statuses a builtin ends with, the
//! version line, the reading of a builtin's arguments from its command
//! line or its standard input, and the options several take (`--help`,
//! `--color`, a process ID). A module of its own, since every builtin's
//! file names it.

use std::ffi::c_int;
use std::io::{BufRead as _, BufReader, Read as _};

use atomos_aosh_common::{Named, assert_sorted_by_name, get_by_sorted_name};
use atomos_aosh_widestring::{L, bytes2wcstring};

use super::help::{self, Page, page, print_page};
use crate::builtins::prelude::*;
use crate::builtins::{
    abbr, argparse, bg, bind, block, r#break, breakpoint, builtin, cd, command, commandline,
    complete, contains, r#continue, count, disown, echo, emit, eval, exit, r#false, fg,
    fish_indent, fish_key_reader, function_management, gettext, history, jobs, math, path, printf,
    pwd, random, read, realpath, r#return, set, set_color, source, status, string, test, r#true,
    r#type, ulimit, wait,
};
use crate::error_format;
use crate::fds::BorrowedFdFile;
use crate::io::OutputStream;
use crate::parse_constants::UNKNOWN_BUILTIN_ERROR_MESSAGE;
use crate::parse_util::argument_is_help;
use crate::parser::{BlockType, LoopStatus};
use crate::proc::{Pid, ProcStatus};
use crate::wutil;

/// A builtin: what it is handed -- the parser, its streams and its
/// arguments, its name first -- and what it ends with.
pub type BuiltinCmd = fn(&mut Parser, &mut IoStreams, &mut [&wstr]) -> BuiltinResult;

/// The prompt `read` shows where none is given.
pub const DEFAULT_READ_PROMPT: &wstr =
    L!("set_color green; echo -n read; set_color --reset; echo -n \"> \"");

/// What `fg` says of the job it sends to the foreground: `%d` its ID,
/// `%s` its command.
pub const FOREGROUND_MESSAGE: &wstr = L!("Send job %d (%s) to foreground");

/// The words the Shell's version is said in after the line of
/// `atomos-version`'s form.
const DESCENT: &str = "the atomos Shell, from fish";

/// The version lines of `program`: `<program> <stated>`, `stated` what
/// `atomos-version` states after a program's name -- the version and in
/// brackets the commit and its day, or `unknown` --, and below it the fish
/// release the Shell follows, `fish_release`.
fn version_lines(program: &wstr, stated: &str, fish_release: &str) -> WString {
    sprintf!("%s %s\n%s %s", program, stated, DESCENT, fish_release)
}

/// What `aosh --version` says: `version_lines` of `program`, its first
/// line atomos-version's (decision 0068, as every program of atomos says
/// it; the coordinator's ruling 4 of 2026-12-29).
pub fn version_string<'a>(program: impl atomos_aosh_printf::ToArg<'a>) -> WString {
    version_lines(
        &sprintf!("%s", program),
        atomos_version::STATED,
        crate::BUILD_VERSION,
    )
}

/// That a builtin ended well, and whether the status before it stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Success {
    /// Whether `$status` keeps the failure of the command before it, as
    /// `set` does after a command substitution failed.
    pub preserve_failure_exit_status: bool,
}

/// A builtin's plain success: `$status` 0.
pub const SUCCESS: Success = Success {
    preserve_failure_exit_status: false,
};

/// The status a builtin failed with (not 0).
pub type ErrorCode = c_int;

/// What a builtin ends with: a success, or the status it failed with.
pub type BuiltinResult = Result<Success, ErrorCode>;

/// A builtin's ending made from and into a numeric status.
pub trait BuiltinResultExt {
    /// The ending of the numeric status `code`: a plain success for 0.
    fn from_dynamic(code: c_int) -> Self;
    /// The numeric status of the ending.
    fn builtin_status_code(&self) -> c_int;
}

impl BuiltinResultExt for BuiltinResult {
    fn from_dynamic(code: c_int) -> Self {
        if code == 0 { Ok(SUCCESS) } else { Err(code) }
    }
    fn builtin_status_code(&self) -> c_int {
        match self {
            Ok(success) => {
                assert!(
                    !success.preserve_failure_exit_status,
                    "a success that keeps the status before it has no status of its own: \
                     only builtin_run reads it"
                );
                0
            }
            Err(status) => *status,
        }
    }
}

/// The status of a command that ended well.
pub const STATUS_CMD_OK: c_int = 0;

/// The status of a command that failed (its arguments right).
pub const STATUS_CMD_ERROR: c_int = 1;

/// The status of a command given wrong arguments -- an unknown option, too
/// few or too many arguments, a number that is none -- unlike arguments
/// that are right and a command that fails with them.
pub const STATUS_INVALID_ARGS: c_int = 2;

/// The status of a command that was not found.
pub const STATUS_CMD_UNKNOWN: c_int = 127;

/// The status of an external command that cannot be run.
pub const STATUS_NOT_EXECUTABLE: c_int = 126;

/// The status of a wildcard that matched nothing.
pub const STATUS_UNMATCHED_WILDCARD: c_int = 124;

/// The status of a command's name that is no name.
pub const STATUS_ILLEGAL_CMD: c_int = 123;

/// The status of a `read` asked to read too much.
pub const STATUS_READ_TOO_MUCH: c_int = 122;

/// The status of an expansion that failed, `$foo[`.
pub const STATUS_EXPAND_ERROR: c_int = 121;

/// The status of `set --query` given no variable.
pub const STATUS_NO_VARIABLES_GIVEN: c_int = 255;

/// A builtin: its name, the function that runs it and the page its
/// `--help` prints.
struct Builtin {
    /// The name a person types.
    name: &'static wstr,
    /// The function that runs it.
    function: BuiltinCmd,
    /// The page of `doc_src/cmds` that documents it: its own, or the
    /// command's whose other name it is (`!` is `not`).
    page: &'static Page,
}

/// Every builtin, by its name, in the order of the names, which the search
/// by name needs. Those bound to [`builtin_generic`] are run by the parser
/// itself; their entry answers `--help`.
const BUILTINS: &[Builtin] = &[
    Builtin {
        name: L!("!"),
        function: builtin_generic,
        page: page("not"),
    },
    Builtin {
        name: L!("."),
        function: source::source,
        page: page("source"),
    },
    Builtin {
        name: L!(":"),
        function: r#true::r#true,
        page: page("true"),
    },
    Builtin {
        name: L!("["), // ]
        function: test::test,
        page: page("test"),
    },
    Builtin {
        name: L!("_"),
        function: gettext::gettext,
        page: page("_"),
    },
    Builtin {
        name: L!("__fish_print_help"),
        function: help::fish_print_help,
        page: page("__fish_print_help"),
    },
    Builtin {
        name: L!("abbr"),
        function: abbr::abbr,
        page: page("abbr"),
    },
    Builtin {
        name: L!("and"),
        function: builtin_generic,
        page: page("and"),
    },
    Builtin {
        name: L!("argparse"),
        function: argparse::argparse,
        page: page("argparse"),
    },
    Builtin {
        name: L!("begin"),
        function: builtin_generic,
        page: page("begin"),
    },
    Builtin {
        name: L!("bg"),
        function: bg::bg,
        page: page("bg"),
    },
    Builtin {
        name: L!("bind"),
        function: bind::bind,
        page: page("bind"),
    },
    Builtin {
        name: L!("block"),
        function: block::block,
        page: page("block"),
    },
    Builtin {
        name: L!("break"),
        function: r#break::r#break,
        page: page("break"),
    },
    Builtin {
        name: L!("breakpoint"),
        function: breakpoint::breakpoint,
        page: page("breakpoint"),
    },
    Builtin {
        name: L!("builtin"),
        function: builtin::builtin,
        page: page("builtin"),
    },
    Builtin {
        name: L!("case"),
        function: builtin_generic,
        page: page("case"),
    },
    Builtin {
        name: L!("cd"),
        function: cd::cd,
        page: page("cd"),
    },
    Builtin {
        name: L!("command"),
        function: command::command,
        page: page("command"),
    },
    Builtin {
        name: L!("commandline"),
        function: commandline::commandline,
        page: page("commandline"),
    },
    Builtin {
        name: L!("complete"),
        function: complete::complete,
        page: page("complete"),
    },
    Builtin {
        name: L!("contains"),
        function: contains::contains,
        page: page("contains"),
    },
    Builtin {
        name: L!("continue"),
        function: r#continue::r#continue,
        page: page("continue"),
    },
    Builtin {
        name: L!("count"),
        function: count::count,
        page: page("count"),
    },
    Builtin {
        name: L!("disown"),
        function: disown::disown,
        page: page("disown"),
    },
    Builtin {
        name: L!("echo"),
        function: echo::echo,
        page: page("echo"),
    },
    Builtin {
        name: L!("else"),
        function: builtin_generic,
        page: page("else"),
    },
    Builtin {
        name: L!("emit"),
        function: emit::emit,
        page: page("emit"),
    },
    Builtin {
        name: L!("end"),
        function: builtin_generic,
        page: page("end"),
    },
    Builtin {
        name: L!("eval"),
        function: eval::eval,
        page: page("eval"),
    },
    Builtin {
        name: L!("exec"),
        function: builtin_generic,
        page: page("exec"),
    },
    Builtin {
        name: L!("exit"),
        function: exit::exit,
        page: page("exit"),
    },
    Builtin {
        name: L!("false"),
        function: r#false::r#false,
        page: page("false"),
    },
    Builtin {
        name: L!("fg"),
        function: fg::fg,
        page: page("fg"),
    },
    Builtin {
        name: L!("fish_indent"),
        function: fish_indent::fish_indent,
        page: page("fish_indent"),
    },
    Builtin {
        name: L!("fish_key_reader"),
        function: fish_key_reader::fish_key_reader,
        page: page("fish_key_reader"),
    },
    Builtin {
        name: L!("for"),
        function: builtin_generic,
        page: page("for"),
    },
    Builtin {
        name: L!("function"),
        function: builtin_generic,
        page: page("function"),
    },
    Builtin {
        name: L!("functions"),
        function: function_management::functions,
        page: page("functions"),
    },
    Builtin {
        name: L!("help"),
        function: help::help,
        page: page("help"),
    },
    Builtin {
        name: L!("history"),
        function: history::history,
        page: page("history"),
    },
    Builtin {
        name: L!("if"),
        function: builtin_generic,
        page: page("if"),
    },
    Builtin {
        name: L!("jobs"),
        function: jobs::jobs,
        page: page("jobs"),
    },
    Builtin {
        name: L!("math"),
        function: math::math,
        page: page("math"),
    },
    Builtin {
        name: L!("not"),
        function: builtin_generic,
        page: page("not"),
    },
    Builtin {
        name: L!("or"),
        function: builtin_generic,
        page: page("or"),
    },
    Builtin {
        name: L!("path"),
        function: path::path,
        page: page("path"),
    },
    Builtin {
        name: L!("printf"),
        function: printf::printf,
        page: page("printf"),
    },
    Builtin {
        name: L!("pwd"),
        function: pwd::pwd,
        page: page("pwd"),
    },
    Builtin {
        name: L!("random"),
        function: random::random,
        page: page("random"),
    },
    Builtin {
        name: L!("read"),
        function: read::read,
        page: page("read"),
    },
    Builtin {
        name: L!("realpath"),
        function: realpath::realpath,
        page: page("realpath"),
    },
    Builtin {
        name: L!("return"),
        function: r#return::r#return,
        page: page("return"),
    },
    Builtin {
        name: L!("set"),
        function: set::set,
        page: page("set"),
    },
    Builtin {
        name: L!("set_color"),
        function: set_color::set_color,
        page: page("set_color"),
    },
    Builtin {
        name: L!("source"),
        function: source::source,
        page: page("source"),
    },
    Builtin {
        name: L!("status"),
        function: status::status,
        page: page("status"),
    },
    Builtin {
        name: L!("string"),
        function: string::string,
        page: page("string"),
    },
    Builtin {
        name: L!("switch"),
        function: builtin_generic,
        page: page("switch"),
    },
    Builtin {
        name: L!("test"),
        function: test::test,
        page: page("test"),
    },
    Builtin {
        name: L!("time"),
        function: builtin_generic,
        page: page("time"),
    },
    Builtin {
        name: L!("true"),
        function: r#true::r#true,
        page: page("true"),
    },
    Builtin {
        name: L!("type"),
        function: r#type::r#type,
        page: page("type"),
    },
    Builtin {
        name: L!("ulimit"),
        function: ulimit::ulimit,
        page: page("ulimit"),
    },
    Builtin {
        name: L!("wait"),
        function: wait::wait,
        page: page("wait"),
    },
    Builtin {
        name: L!("while"),
        function: builtin_generic,
        page: page("while"),
    },
];
assert_sorted_by_name!(BUILTINS);

impl Named for Builtin {
    fn name(&self) -> &'static wstr {
        self.name
    }
}

/// The builtin called `name`.
fn builtin_lookup(name: &wstr) -> Option<&'static Builtin> {
    get_by_sorted_name(name, BUILTINS)
}

/// Whether a builtin is called `name`.
#[must_use]
pub fn builtin_exists(name: &wstr) -> bool {
    builtin_lookup(name).is_some()
}

/// The keywords whose `-h` and `--help` the builtins answer, since the
/// parser hands them on as if they were commands.
const HELP_KEYWORDS: [&wstr; 7] = [
    L!("for"),
    L!("while"),
    L!("function"),
    L!("if"),
    L!("end"),
    L!("switch"),
    L!("case"),
];

/// Whether `command` is a keyword whose `-h` and `--help` the builtins
/// answer.
fn keyword_needs_help(command: &wstr) -> bool {
    HELP_KEYWORDS.contains(&command)
}

/// The page the builtin `name` prints for `--help`, where it is one.
#[must_use]
pub(crate) fn builtin_page(name: &wstr) -> Option<&'static Page> {
    builtin_lookup(name).map(|builtin| builtin.page)
}

/// The status a builtin's numeric `code` is said as: past 255 it is 255,
/// since a status is a byte and a multiple of 256 would read 0; below
/// nought, the magnitude of its sum with 256 taken modulo 256, and 255
/// where that is nought (a warning names `builtin`).
fn said_status(builtin: &wstr, code: c_int) -> c_int {
    if code > 255 {
        return 255;
    }
    if code >= 0 {
        return code;
    }
    flogf!(
        warning,
        "builtin %s returned invalid exit code %d",
        builtin,
        code
    );
    match ((256 + code) % 256).abs() {
        0 => 255,
        status => status,
    }
}

/// Runs the builtin `argv` names, its first word, with the rest of `argv`,
/// and its status: the builtin's failure first, then a failure to write
/// its output, then one to write its errors.
pub fn builtin_run(parser: &mut Parser, argv: &mut [&wstr], streams: &mut IoStreams) -> ProcStatus {
    let Some(&name) = argv.first() else {
        return ProcStatus::from_exit_code(STATUS_INVALID_ARGS);
    };
    // A keyword followed by `-h` or `--help` is handed on by the parser as
    // if it were a command; its help is shown here.
    if argv.len() == 2 && argument_is_help(argv[1]) && keyword_needs_help(name) {
        builtin_print_help(parser, streams, name);
        return ProcStatus::from_exit_code(STATUS_CMD_OK);
    }
    let Some(builtin) = builtin_lookup(name) else {
        flogf!(error, "%s", sprintf!(UNKNOWN_BUILTIN_ERROR_MESSAGE, name));
        return ProcStatus::from_exit_code(STATUS_CMD_ERROR);
    };
    let ended = (builtin.function)(parser, streams, argv);
    let output_status = streams.out.flush_and_check_error();
    let error_status = streams.error.flush_and_check_error();
    match resolved_status(ended, output_status, error_status) {
        Some(code) => ProcStatus::from_exit_code(said_status(name, code)),
        None => ProcStatus::empty(),
    }
}

/// The status of a builtin that `ended` so, whose output's flush gave
/// `output_status` and its errors' `error_status`: its own failure first,
/// then the output's, then the errors'; `None` where it keeps the status
/// before it.
fn resolved_status(
    ended: BuiltinResult,
    output_status: c_int,
    error_status: c_int,
) -> Option<c_int> {
    match ended {
        Ok(Success {
            preserve_failure_exit_status: true,
        }) => None,
        Ok(_) if output_status != 0 => Some(output_status),
        Ok(_) => Some(error_status),
        Err(status) => Some(status),
    }
}

/// The names of every builtin a person calls: a name that begins with
/// `__` is the Shell's own, as a function so named is, and is not listed.
pub fn builtin_get_names() -> impl Iterator<Item = &'static wstr> {
    BUILTINS
        .iter()
        .map(|builtin| builtin.name)
        .filter(|name| !name.as_char_slice().starts_with(&['_', '_']))
}

/// The one-line description of the builtin or keyword `name`, which
/// completion shows beside it.
#[must_use]
pub fn builtin_get_desc(name: &wstr) -> Option<&'static wstr> {
    let description = match name {
        _ if name == "!" => L!("Negate exit status of job"),
        _ if name == "." => L!("Evaluate contents of file"),
        _ if name == ":" => L!("Return a successful result"),
        _ if name == "[" => L!("Test a condition"), // ]
        _ if name == "_" => L!("Give back a message unchanged"),
        _ if name == "abbr" => L!("Manage abbreviations"),
        _ if name == "and" => L!("Run command if last command succeeded"),
        _ if name == "argparse" => L!("Parse options in fish script"),
        _ if name == "begin" => L!("Create a block of code"),
        _ if name == "bg" => L!("Send job to background"),
        _ if name == "bind" => L!("Handle fish key bindings"),
        _ if name == "block" => L!("Temporarily block delivery of events"),
        _ if name == "break" => L!("Stop the innermost loop"),
        _ if name == "breakpoint" => L!("Halt execution and start debug prompt"),
        _ if name == "builtin" => L!("Run a builtin specifically"),
        _ if name == "case" => L!("Block of code to run conditionally"),
        _ if name == "cd" => L!("Change working directory"),
        _ if name == "command" => L!("Run a command specifically"),
        _ if name == "commandline" => L!("Set or get the commandline"),
        _ if name == "complete" => L!("Edit command specific completions"),
        _ if name == "contains" => L!("Search for a specified string in a list"),
        _ if name == "continue" => L!("Skip over remaining innermost loop"),
        _ if name == "count" => L!("Count the number of arguments"),
        _ if name == "disown" => L!("Remove job from job list"),
        _ if name == "echo" => L!("Print arguments"),
        _ if name == "else" => L!("Evaluate block if condition is false"),
        _ if name == "emit" => L!("Emit an event"),
        _ if name == "end" => L!("End a block of commands"),
        _ if name == "eval" => L!("Evaluate a string as a statement"),
        _ if name == "exec" => L!("Run command in current process"),
        _ if name == "exit" => L!("Exit the shell"),
        _ if name == "false" => L!("Return an unsuccessful result"),
        _ if name == "fg" => L!("Send job to foreground"),
        _ if name == "fish_indent" => L!("Indent or prettify fish code"),
        _ if name == "fish_key_reader" => L!("explore what characters keyboard keys send"),
        _ if name == "for" => L!("Perform a set of commands multiple times"),
        _ if name == "function" => L!("Define a new function"),
        _ if name == "functions" => L!("List or remove functions"),
        _ if name == "help" => L!("Print the page of a command"),
        _ if name == "history" => L!("History of commands executed by user"),
        _ if name == "if" => L!("Evaluate block if condition is true"),
        _ if name == "jobs" => L!("Print currently running jobs"),
        _ if name == "math" => L!("Evaluate math expressions"),
        _ if name == "not" => L!("Negate exit status of job"),
        _ if name == "or" => L!("Execute command if previous command failed"),
        _ if name == "path" => L!("Handle paths"),
        _ if name == "printf" => L!("Prints formatted text"),
        _ if name == "pwd" => L!("Print the working directory"),
        _ if name == "random" => L!("Generate random number"),
        _ if name == "read" => L!("Read a line of input into variables"),
        _ if name == "realpath" => L!("Show absolute path sans symlinks"),
        _ if name == "return" => L!("Stop the currently evaluated function"),
        _ if name == "set" => L!("Handle environment variables"),
        _ if name == "set_color" => L!("Set the terminal color"),
        _ if name == "source" => L!("Evaluate contents of file"),
        _ if name == "status" => L!("Return status information about aosh"),
        _ if name == "string" => L!("Manipulate strings"),
        _ if name == "switch" => L!("Conditionally run blocks of code"),
        _ if name == "test" => L!("Test a condition"),
        _ if name == "time" => L!("Measure how long a command or block takes"),
        _ if name == "true" => L!("Return a successful result"),
        _ if name == "type" => L!("Check if a thing is a thing"),
        _ if name == "ulimit" => L!("Get/set resource usage limits"),
        _ if name == "wait" => L!("Await background process completion"),
        _ if name == "while" => L!("Perform a command multiple times"),
        _ => return None,
    };
    Some(description)
}

/// Shows the help of the builtin or keyword `command`: its page, compiled
/// in; where it has none, says so.
pub fn builtin_print_help(_parser: &mut Parser, streams: &mut IoStreams, command: &wstr) {
    match builtin_page(command).or_else(|| help::found(command)) {
        Some(page) => print_page(streams, page),
        None => error_format!(Error::MISSING_HELP, command)
            .cmd(command)
            .finish(streams),
    }
}

/// Says that `command` does not know the option `option`, with the
/// script's line and the help hint where `print_hints`.
pub fn builtin_unknown_option(
    parser: &Parser,
    streams: &mut IoStreams,
    command: &wstr,
    option: &wstr,
    print_hints: bool,
) {
    let error = error_format!(Error::UNKNOWN_OPT, option).cmd(command);
    with_hints(error, parser, print_hints).finish(streams);
}

/// `error`, with the script's line and the help hint where `print_hints`.
fn with_hints<'a>(error: Error<'a>, parser: &'a Parser, print_hints: bool) -> Error<'a> {
    if print_hints {
        error.full_trailer(parser)
    } else {
        error
    }
}

/// Says that the option `option` of `command` (or of its `subcommand`)
/// lacks its argument: of `-qc`, whose last letter lacks it, `-c`.
pub fn builtin_missing_argument(
    parser: &Parser,
    streams: &mut IoStreams,
    command: &wstr,
    subcommand: Option<&wstr>,
    option: &wstr,
    print_hints: bool,
) {
    let error = if option.char_at(0) == '-' && option.char_at(1) != '-' {
        let letter = &option[option.len() - 1..];
        error_format!(Error::MISSING_OPT_ARG, L!("-").to_owned() + letter)
    } else {
        error_format!(Error::MISSING_OPT_ARG, option)
    };
    let error = match subcommand {
        Some(subcommand) => error.subcmd(command, subcommand),
        None => error.cmd(command),
    };
    with_hints(error, parser, print_hints).finish(streams);
}

/// Says that the option `option` of `command` takes no argument.
pub fn builtin_unexpected_argument(
    parser: &Parser,
    streams: &mut IoStreams,
    command: &wstr,
    option: &wstr,
    print_hints: bool,
) {
    let error = error_format!(Error::UNEXP_OPT_ARG, option).cmd(command);
    with_hints(error, parser, print_hints).finish(streams);
}

/// Writes to `output` the trailer of an error said by hand: a blank line,
/// the script's line where the parser is at one, and the help hint of
/// `command`.
pub fn builtin_print_error_trailer(parser: &Parser, output: &mut OutputStream, command: &wstr) {
    output.append('\n');
    let stacktrace = parser.current_line();
    // Never two blank lines where there is no line.
    if !stacktrace.is_empty() {
        output.appendln(&stacktrace);
    }
    output.appendln(&help::hint(command));
}

/// The options of a builtin that takes `--help` alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HelpOnlyCmdOpts {
    /// Whether `--help` was given.
    pub print_help: bool,
    /// The index of the first argument after the options.
    pub optind: usize,
}

impl HelpOnlyCmdOpts {
    /// The options at the start of `args`, `args[0]` the builtin's name.
    ///
    /// # Errors
    ///
    /// [`STATUS_INVALID_ARGS`] where an option is unknown or `--help` is
    /// given an argument; the refusal is said.
    pub fn read(
        args: &mut [&wstr],
        parser: &mut Parser,
        streams: &mut IoStreams,
    ) -> Result<Self, ErrorCode> {
        const SHORT_OPTIONS: &wstr = L!("+h");
        const LONG_OPTIONS: &[WOption] = &[wopt(L!("help"), ArgType::NoArgument, 'h')];
        let command = args[0];
        let mut print_help = false;
        let mut getopt = WGetopter::new(SHORT_OPTIONS, LONG_OPTIONS, args);
        while let Some(option) = getopt.next_opt() {
            let report: fn(&Parser, &mut IoStreams, &wstr, &wstr, bool) = match option {
                'h' => {
                    print_help = true;
                    continue;
                }
                ';' => builtin_unexpected_argument,
                '?' => builtin_unknown_option,
                other => unreachable!(
                    "wgetopt gives only 'h' of \"+h\", or ';' or '?' (no option takes an \
                     argument, so never ':'); it gave {other:?}"
                ),
            };
            report(
                parser,
                streams,
                command,
                getopt.argv[getopt.wopt_index - 1],
                true,
            );
            return Err(STATUS_INVALID_ARGS);
        }
        Ok(HelpOnlyCmdOpts {
            print_help,
            optind: getopt.wopt_index,
        })
    }
}

/// Where the arguments read from standard input end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitBehaviour {
    /// At each newline.
    Newline,
    /// At each NUL where the first `PATH_MAX` bytes hold one, else at
    /// each newline: `-z`'s or `--null-in`'s default.
    InferNull,
    /// At each NUL.
    Null,
    /// Nowhere: the whole input is one argument.
    Never,
}

/// The byte an argument read from standard input ends at, once
/// [`SplitBehaviour::InferNull`] is decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Delimiter {
    /// A newline, dropped from the argument and remembered.
    Newline,
    /// A NUL, dropped from the argument.
    Null,
    /// None: the input whole.
    End,
}

/// One argument of a builtin, from its command line or its standard input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputValue<'args> {
    /// The argument.
    pub arg: Cow<'args, wstr>,
    /// Whether the builtin's output of it ends with a newline: not for the
    /// last line of an input that ends without one, so that none is made
    /// up.
    pub want_newline: bool,
}

impl<'args> InputValue<'args> {
    /// The argument `arg`, and whether its output ends with a newline.
    #[must_use]
    pub fn new(arg: Cow<'args, wstr>, want_newline: bool) -> Self {
        Self { arg, want_newline }
    }
}

/// A builtin's arguments, from its command line or, where its standard
/// input is redirected, from that input.
pub struct Arguments<'args, 'iter> {
    /// Where the arguments read from standard input end.
    split_behaviour: SplitBehaviour,
    /// Where the arguments come from.
    source: ArgvSource<'args, 'iter>,
}

impl std::fmt::Debug for Arguments<'_, '_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Arguments")
            .field("split_behaviour", &self.split_behaviour)
            .finish_non_exhaustive()
    }
}

/// Where a builtin's arguments come from.
enum ArgvSource<'args, 'iter> {
    /// Its command line.
    Args {
        /// The arguments handed to the builtin.
        args: &'iter [&'args wstr],
        /// The index of the next argument.
        next: &'iter mut usize,
    },
    /// Its standard input.
    Stdin {
        /// Storage for reading, reused.
        buffer: Vec<u8>,
        /// The input.
        reader: BufReader<BorrowedFdFile>,
    },
}

impl<'args, 'iter> Arguments<'args, 'iter> {
    /// The arguments of `args` from `next` on; or, where the builtin's
    /// standard input is redirected and open, its input's lines, read
    /// `chunk_size` bytes at a time.
    pub fn new(
        args: &'iter [&'args wstr],
        next: &'iter mut usize,
        streams: &mut IoStreams,
        chunk_size: usize,
    ) -> Self {
        let source = match (streams.stdin_is_directly_redirected, &streams.stdin_file) {
            (true, Some(input)) => ArgvSource::Stdin {
                buffer: Vec::new(),
                reader: BufReader::with_capacity(chunk_size, input.clone()),
            },
            _ => ArgvSource::Args { args, next },
        };
        Arguments {
            split_behaviour: SplitBehaviour::Newline,
            source,
        }
    }

    /// The arguments, those of standard input ending as `split_behaviour`
    /// says.
    #[must_use]
    pub fn with_split_behaviour(mut self, split_behaviour: SplitBehaviour) -> Self {
        self.split_behaviour = split_behaviour;
        self
    }
}

/// Where the next argument of `reader` ends, deciding
/// [`SplitBehaviour::InferNull`] by its first buffer, which is not
/// consumed: `None` where nothing can be read.
fn delimiter(
    split_behaviour: &mut SplitBehaviour,
    reader: &mut BufReader<BorrowedFdFile>,
) -> Option<Delimiter> {
    Some(match *split_behaviour {
        SplitBehaviour::Newline => Delimiter::Newline,
        SplitBehaviour::Null => Delimiter::Null,
        SplitBehaviour::Never => Delimiter::End,
        SplitBehaviour::InferNull => {
            let (decided, delimiter) = if reader.fill_buf().ok()?.contains(&b'\0') {
                (SplitBehaviour::Null, Delimiter::Null)
            } else {
                (SplitBehaviour::Newline, Delimiter::Newline)
            };
            *split_behaviour = decided;
            delimiter
        }
    })
}

/// The next argument of `reader`, up to `delimiter`, read into `buffer`;
/// `None` at the end or where reading fails.
fn read_argument(
    reader: &mut BufReader<BorrowedFdFile>,
    buffer: &mut Vec<u8>,
    delimiter: Delimiter,
) -> Option<InputValue<'static>> {
    let read = match delimiter {
        Delimiter::Newline => reader.read_until(b'\n', buffer),
        Delimiter::Null => reader.read_until(b'\0', buffer),
        Delimiter::End => reader.read_to_end(buffer),
    }
    .ok()?;
    if read == 0 {
        return None;
    }
    // The delimiter goes, which no builtin expects; a newline is
    // remembered, so that a last line without one gets none.
    let (end, want_newline) = match (delimiter, buffer.last()) {
        (Delimiter::Newline, Some(b'\n')) => (read - 1, true),
        (Delimiter::Null, Some(b'\0')) => (read - 1, false),
        _ => (read, false),
    };
    let argument = bytes2wcstring(&buffer[..end]);
    buffer.clear();
    Some(InputValue::new(Cow::Owned(argument), want_newline))
}

impl<'args> Iterator for Arguments<'args, '_> {
    type Item = InputValue<'args>;

    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.source {
            ArgvSource::Args { args, next } => {
                let argument = args.get(**next)?;
                **next += 1;
                Some(InputValue::new(Cow::Borrowed(argument), true))
            }
            ArgvSource::Stdin { reader, buffer } => {
                let delimiter = delimiter(&mut self.split_behaviour, reader)?;
                read_argument(reader, buffer, delimiter)
            }
        }
    }
}

/// The process ID `arg` names, for `command`.
///
/// # Errors
///
/// [`STATUS_INVALID_ARGS`] where `arg` is no positive number; the refusal
/// is said.
pub fn parse_pid(streams: &mut IoStreams, command: &wstr, arg: &wstr) -> Result<Pid, ErrorCode> {
    parsed_pid(streams, command, arg, fish_wcstoi(arg))
}

/// The process ID `arg` names for `command`, or `None` for `0`.
///
/// # Errors
///
/// [`STATUS_INVALID_ARGS`] where `arg` is no number of 0 or more; the
/// refusal is said.
pub fn parse_pid_may_be_zero(
    streams: &mut IoStreams,
    command: &wstr,
    arg: &wstr,
) -> Result<Option<Pid>, ErrorCode> {
    let parsed = fish_wcstoi(arg);
    if parsed == Ok(0) {
        return Ok(None);
    }
    parsed_pid(streams, command, arg, parsed).map(Some)
}

/// The process ID of `parsed`, read from `arg`, where it is positive; else
/// the refusal, said for `command`.
fn parsed_pid(
    streams: &mut IoStreams,
    command: &wstr,
    arg: &wstr,
    parsed: Result<i32, wutil::Error>,
) -> Result<Pid, ErrorCode> {
    if let Ok(pid @ 1..) = parsed {
        return Ok(Pid::new(pid));
    }
    error_format!("'%s' is not a valid process ID", arg)
        .cmd(command)
        .finish(streams);
    Err(STATUS_INVALID_ARGS)
}

/// The builtin of the keywords the parser runs itself: it answers
/// `--help`, shows the help where it is given no argument (and for
/// `time`, always) and fails otherwise.
fn builtin_generic(
    parser: &mut Parser,
    streams: &mut IoStreams,
    argv: &mut [&wstr],
) -> BuiltinResult {
    let count = argv.len();
    let options = HelpOnlyCmdOpts::read(argv, parser, streams)?;
    if options.print_help {
        builtin_print_help(parser, streams, argv[0]);
        return Ok(SUCCESS);
    }
    // Given nothing, it is a "naked invocation", answered with the help.
    if count == 1 || argv[0] == "time" {
        builtin_print_help(parser, streams, argv[0]);
        return Err(STATUS_INVALID_ARGS);
    }
    Err(STATUS_CMD_ERROR)
}

/// The builtins `break` and `continue`: end the innermost loop, or its
/// iteration.
///
/// # Errors
///
/// [`STATUS_INVALID_ARGS`] where an argument is given;
/// [`STATUS_CMD_ERROR`] outside of a loop.
pub fn builtin_break_continue(
    parser: &mut Parser,
    streams: &mut IoStreams,
    argv: &mut [&wstr],
) -> BuiltinResult {
    let is_break = argv[0] == "break";
    let count = argv.len();
    let options = HelpOnlyCmdOpts::read(argv, parser, streams)?;
    if options.print_help {
        builtin_print_help(parser, streams, argv[0]);
        return Ok(SUCCESS);
    }
    if count != 1 {
        error_format!(Error::UNKNOWN_OPT, argv[1])
            .cmd(argv[0])
            .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    }
    // A real loop: the syntax tree holds it, but `eval break` is run
    // where no loop may be; a function call ends the search.
    let in_loop = parser
        .blocks_iter_rev()
        .take_while(|block| !block.is_function_call())
        .any(|block| [BlockType::WhileBlock, BlockType::ForBlock].contains(&block.typ()));
    if !in_loop {
        streams
            .error
            .appendln(&sprintf!("%s: Not inside of loop", argv[0]));
        return Err(STATUS_CMD_ERROR);
    }
    parser.libdata_mut().loop_status = if is_break {
        LoopStatus::Breaks
    } else {
        LoopStatus::Continues
    };
    Ok(SUCCESS)
}

/// The option character of `--color`, which no letter stands for.
pub const COLOUR_OPTION_CHAR: char = '\x10';

/// Whether a builtin colours its output: `--color`'s value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Colour {
    /// Where its output is a terminal.
    #[default]
    Auto,
    /// Always.
    Always,
    /// Never.
    Never,
}

impl TryFrom<&wstr> for Colour {
    type Error = ();
    fn try_from(value: &wstr) -> Result<Self, Self::Error> {
        match value {
            _ if value == "auto" => Ok(Colour::Auto),
            _ if value == "always" => Ok(Colour::Always),
            _ if value == "never" => Ok(Colour::Never),
            _ => Err(()),
        }
    }
}

impl Colour {
    /// Whether output written to `streams` is coloured.
    #[must_use]
    pub fn enabled(self, streams: &IoStreams) -> bool {
        match self {
            Colour::Always => true,
            Colour::Never => false,
            Colour::Auto => streams.out_is_terminal(),
        }
    }

    /// The colouring `--color`'s argument `value` names, for `command`.
    ///
    /// # Errors
    ///
    /// [`STATUS_INVALID_ARGS`] where it names none; the refusal is said.
    pub fn read(streams: &mut IoStreams, command: &wstr, value: &wstr) -> Result<Self, ErrorCode> {
        Self::try_from(value).map_err(|()| {
            error_format!(
                "Invalid value for '--color' option: '%s'. Expected 'always', 'never', or 'auto'",
                value
            )
            .cmd(command)
            .finish(streams);
            STATUS_INVALID_ARGS
        })
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::c_int;

    use super::{
        Arguments, BUILTINS, BuiltinResult, BuiltinResultExt as _, Colour, ErrorCode,
        HELP_KEYWORDS, STATUS_CMD_ERROR, STATUS_INVALID_ARGS, SUCCESS, Success, builtin_exists,
        builtin_get_desc, builtin_get_names, builtin_page, builtin_print_error_trailer,
        builtin_print_help, builtin_run, parse_pid, parse_pid_may_be_zero, resolved_status,
        said_status, version_lines, version_string,
    };
    use crate::builtins::shared::help::{self, found, page};
    use crate::builtins::shared::tests::{Answer, run, script};
    use crate::io::{IoChain, IoStreams, OutputStream, StringOutputStream};
    use crate::parser::Parser;
    use crate::prelude::*;
    use crate::tests::prelude::*;

    /// Verifies: REQ-SHELL-191. Technique: partition.
    /// Oracle: specification. The version lines: the program's name and
    /// what `atomos-version` states after a name, then the Shell's descent.
    #[test]
    fn the_version_lines_name_the_program_and_the_shell_s_descent() {
        let stated = "0.1.0 (0123456789abcdef0123456789abcdef01234567 2026-12-29)";
        let said = version_lines(L!("aosh"), stated, "4.10.0").to_string();
        assert_eq!(
            said,
            "aosh 0.1.0 (0123456789abcdef0123456789abcdef01234567 2026-12-29)\n\
             the atomos Shell, from fish 4.10.0"
        );
    }

    /// Verifies: REQ-SHELL-191. Technique: scenario. Oracle:
    /// `atomos-version` (decision 0068): the line this build says is the one
    /// every program of atomos says, with the name `aosh`.
    #[test]
    fn the_built_version_line_is_atomos_version_s() {
        let said = version_string("aosh").to_string();
        let lines: Vec<&str> = said.lines().collect();
        assert_eq!(
            lines,
            [
                atomos_version::Identity::of("aosh").to_string().as_str(),
                "the atomos Shell, from fish 4.10.0"
            ]
        );
    }

    /// `argv` run by `builtin_run` in a parser of its own, its status and
    /// what it said on its standard error.
    fn run_by_name(argv: &[&str]) -> (i32, String) {
        let _serial = serial();
        test_init();
        let parser = &mut TestParser::new();
        let mut output = OutputStream::String(StringOutputStream::new());
        let mut error = OutputStream::String(StringOutputStream::new());
        let chain = IoChain::new();
        let mut streams = IoStreams::new(&mut output, &mut error, &chain);
        let words: Vec<WString> = argv.iter().copied().map(WString::from_str).collect();
        let mut words: Vec<&wstr> = words.iter().map(WString::as_utfstr).collect();
        let status = builtin_run(parser, &mut words, &mut streams).status_value();
        (status, error.contents().to_string())
    }

    /// Verifies: REQ-SHELL-236. Technique: partition. Oracle: specification.
    /// A builtin is run by its name; no name, or a name no builtin has, is
    /// refused (fish's builtin.rst: only builtins are run so).
    #[test]
    fn a_builtin_is_run_by_its_name_and_no_other_name_is() {
        assert_eq!(run_by_name(&["math", "1 + 1"]).0, 0);
        assert_eq!(run_by_name(&[]).0, STATUS_INVALID_ARGS);
        assert_eq!(run_by_name(&["nonesuch"]).0, STATUS_CMD_ERROR);
        assert!(builtin_exists(L!("math")));
        assert!(!builtin_exists(L!("nonesuch")));
    }

    /// Verifies: REQ-SHELL-236. Technique: boundary. Oracle: specification.
    /// A status past 255 is 255 (fish's tests/checks/basic.fish); below
    /// nought, a warning and the remainder fish's
    /// tests/checks/status-value.fish gives: -5 is 251, -1 and -256 are
    /// 255.
    #[test]
    fn a_status_outside_a_byte_is_said_as_one() {
        let status_of = |code: &str| {
            script(
                &format!("function f; return {code}; end; f; echo $status; functions -e f"),
                None,
            )
            .output
        };
        assert_eq!(status_of("255"), "255\n");
        assert_eq!(status_of("300"), "255\n");
        assert_eq!(status_of("-5"), "251\n");
        assert_eq!(status_of("-1"), "255\n");
        assert_eq!(status_of("-256"), "255\n");
    }

    /// Verifies: REQ-SHELL-236. Technique: boundary. Oracle: specification.
    /// A code outside a byte made one: past 255 it is 255, below nought
    /// the remainder of fish's tests/checks/status-value.fish (-5 is 251,
    /// -1, -256 and -512 are 255, never 0).
    #[test]
    fn a_code_outside_a_byte_is_brought_into_one() {
        for (code, status) in [
            (0, 0),
            (255, 255),
            (256, 255),
            (300, 255),
            (-5, 251),
            (-1, 255),
            (-255, 1),
            (-256, 255),
            (-512, 255),
        ] {
            assert_eq!(said_status(L!("exit"), code), status, "{code}");
        }
    }

    /// Verifies: REQ-SHELL-236. Technique: decision-table. Oracle: specification.
    /// A builtin's own failure counts first, then a failure to keep its
    /// output (122 for output discarded past `fish_read_limit`, fish's
    /// tests/checks/cmdsub-limit.fish), then one to write its errors; a
    /// success that keeps the status before it has none of its own.
    #[test]
    fn a_status_is_the_builtin_s_then_its_streams_in_order() {
        let kept = Ok(Success {
            preserve_failure_exit_status: true,
        });
        assert_eq!(resolved_status(kept, 122, 1), None);
        assert_eq!(resolved_status(Ok(SUCCESS), 0, 0), Some(0));
        assert_eq!(resolved_status(Ok(SUCCESS), 122, 1), Some(122));
        assert_eq!(resolved_status(Ok(SUCCESS), 0, 1), Some(1));
        assert_eq!(resolved_status(Err(2), 122, 1), Some(2));
    }

    /// Verifies: REQ-SHELL-236. Technique: partition. Oracle: specification.
    /// A builtin whose closed standard error it never wrote to keeps its
    /// status (fish's tests/checks/exit-status-with-closing-stderr.fish),
    /// and `set` keeps the failure of its command substitution (set.rst).
    #[test]
    fn a_status_is_the_builtin_s_then_its_streams() {
        assert_eq!(script("math 1 2>&-; echo $status", None).output, "1\n0\n");
        assert_eq!(
            script("argparse r-require= -- --require 2>&-; echo $status", None).output,
            "2\n"
        );
        assert_eq!(script("set x (false); echo $status", None).output, "1\n");
    }

    /// Verifies: REQ-SHELL-236. Technique: partition. Oracle: invariant.
    /// Every builtin has a one-line description, which completion shows
    /// beside it; a name that is none has none.
    #[test]
    fn every_builtin_has_its_description() {
        let names: Vec<&wstr> = builtin_get_names().collect();
        assert!(names.contains(&L!("math")) && names.contains(&L!("while")));
        for name in names {
            assert!(
                builtin_get_desc(name).is_some_and(|text| !text.is_empty()),
                "{name}"
            );
        }
        for keyword in [
            "not", "else", "end", "case", "exec", "for", "function", "if", "switch",
        ] {
            assert!(
                builtin_get_desc(&WString::from_str(keyword)).is_some(),
                "{keyword}"
            );
        }
        assert_eq!(builtin_get_desc(L!("nonesuch")), None);
    }

    /// The builtins whose arguments are data, `--help` among them, as their
    /// pages say: POSIX's `echo`, `printf`, `test` and `[`, `true`, `false`
    /// and `:`, `count` ("not even -h or --help") and `eval`, whose pages
    /// `help` prints.
    /// Verifies: REQ-SHELL-476. Technique: exhaustive, over every builtin
    /// and every keyword the builtins answer `--help` for. Oracle: the
    /// pages of `doc_src/cmds`, as the generator converted them: each
    /// prints its page on its standard output, nothing on its error, and
    /// ends with status 0; a builtin's other name prints the page of the
    /// command it is.
    #[test]
    fn every_builtin_s_help_is_its_page() {
        for builtin in BUILTINS {
            let name = builtin.name.to_string();
            if help::HELP_IS_DATA.contains(&builtin.name) {
                continue;
            }
            let answer = script(&format!("builtin '{name}' --help; echo $status"), None);
            let page = builtin_page(builtin.name).expect("every builtin has its page");
            assert_eq!(answer.output, format!("{}0\n", page.text), "{name}");
            assert_eq!(answer.error, "", "{name}");
        }
        // A keyword's help as the parser hands it on (`end --help` alone is
        // no script the parser takes, so the builtins are asked directly).
        for keyword in HELP_KEYWORDS {
            let _serial = serial();
            test_init();
            let parser = &mut TestParser::new();
            let mut output = OutputStream::String(StringOutputStream::new());
            let mut error = OutputStream::String(StringOutputStream::new());
            let chain = IoChain::new();
            let mut streams = IoStreams::new(&mut output, &mut error, &chain);
            let mut argv = [keyword, L!("--help")];
            let status = builtin_run(parser, &mut argv, &mut streams);
            let page = found(keyword).expect("every keyword has its page");
            assert_eq!(status.status_value(), 0, "{keyword}");
            assert_eq!(output.contents(), page.text, "{keyword}");
            assert_eq!(error.contents(), "", "{keyword}");
        }
        assert_eq!(builtin_page(L!("!")).map(|page| page.name), Some("not"));
        assert_eq!(builtin_page(L!("[")).map(|page| page.name), Some("test"));
        assert!(builtin_page(L!("nonesuch")).is_none());
    }

    /// Verifies: REQ-SHELL-476. Technique: error guessing. Oracle:
    /// specification: the help of a name that is no command's says there is
    /// none, on the standard error.
    #[test]
    fn the_help_of_no_command_says_there_is_none() {
        let _serial = serial();
        test_init();
        let parser = &mut TestParser::new();
        let mut output = OutputStream::String(StringOutputStream::new());
        let mut error = OutputStream::String(StringOutputStream::new());
        let chain = IoChain::new();
        let mut streams = IoStreams::new(&mut output, &mut error, &chain);
        builtin_print_help(parser, &mut streams, L!("no such"));
        assert_eq!(output.contents(), "");
        assert_eq!(error.contents(), "no such: no help for 'no such'\n");
    }

    /// Verifies: REQ-SHELL-236. Technique: decision-table. Oracle: specification.
    /// The keywords the parser runs: `--help` answered, given nothing the
    /// help and status 2 (`time` always), given arguments status 1.
    #[test]
    fn a_keyword_run_as_a_builtin_answers_only_its_help() {
        let ran = script(
            "builtin and --help; echo $status; builtin and x; echo $status; \
             builtin time x; echo $status; builtin begin; echo $status",
            None,
        );
        assert_eq!(
            ran.output,
            format!(
                "{}0\n1\n{}2\n{}2\n",
                page("and").text,
                page("time").text,
                page("begin").text
            )
        );
    }

    /// Verifies: REQ-SHELL-239. Technique: state-transition. Oracle: specification.
    /// `break` and `continue` inside a loop, and refused outside one, by
    /// `eval` and across a function's call (fish's
    /// tests/checks/basic.fish), or given an argument.
    #[test]
    fn break_and_continue_act_only_inside_a_loop() {
        let looped = script(
            "for i in 1 2 3 4; if test $i = 2; continue; end; if test $i = 4; break; end; \
             echo $i; end",
            None,
        );
        assert_eq!(looped.output, "1\n3\n");
        let outside = script(
            "eval break; eval continue; function f; eval break; end; for i in 1; f; end; \
             echo $status; functions -e f",
            None,
        );
        assert_eq!(
            outside.error,
            "break: Not inside of loop\ncontinue: Not inside of loop\nbreak: Not inside of loop\n"
        );
        assert_eq!(outside.output, "1\n");
        let argued = script("for i in 1; eval break now; echo $status; end", None);
        assert!(
            argued.error.starts_with("break: now: unknown option\n"),
            "{argued:?}"
        );
        assert_eq!(argued.output, "2\n");
    }

    /// Verifies: REQ-SHELL-236. Technique: partition. Oracle: specification.
    /// The refusals of an option: unknown, given an argument it does not
    /// take, or lacking one -- of `-s` alone and inside `-hs` the letter,
    /// of `--scale` the long name -- with the line and the help hint.
    #[test]
    fn an_option_s_refusal_names_the_option() {
        let unknown = script("break -x", None);
        assert!(
            unknown.error.starts_with("break: -x: unknown option\n"),
            "{unknown:?}"
        );
        assert!(
            unknown
                .error
                .ends_with("(Type 'break --help' for related documentation)\n"),
            "{unknown:?}"
        );
        let surplus = script("break --help=x", None);
        assert!(
            surplus
                .error
                .starts_with("break: --help=x: option does not take an argument\n"),
            "{surplus:?}"
        );
        for (given, said) in [
            ("-s", "math: -s: option requires an argument\n"),
            ("-hs", "math: -s: option requires an argument\n"),
            ("--scale", "math: --scale: option requires an argument\n"),
        ] {
            let missing = script(&format!("math {given}"), None);
            assert!(missing.error.starts_with(said), "{missing:?}");
        }
        let of_a_subcommand = script("string pad -w", None);
        assert!(
            of_a_subcommand
                .error
                .starts_with("string pad: -w: option requires an argument\n"),
            "{of_a_subcommand:?}"
        );
    }

    /// Verifies: REQ-SHELL-235, REQ-SHELL-477. Technique: partition.
    /// Oracle: specification. The trailer an error said by hand ends with:
    /// a blank line, the script's line where the parser is at one, and the
    /// hint naming the command's `--help`.
    #[test]
    fn the_trailer_of_an_error_names_the_help_page() {
        let at_a_line = script("fg nope", None);
        assert_eq!(
            at_a_line.error,
            "fg: 'nope' is not a valid process ID\n\nStandard input (line 3): \nfg nope\n^\n\n\
             (Type 'fg --help' for related documentation)\n"
        );
        let _serial = serial();
        test_init();
        let parser = TestParser::new();
        let mut output = OutputStream::String(StringOutputStream::new());
        builtin_print_error_trailer(&parser, &mut output, L!("fg"));
        assert_eq!(
            output.contents(),
            "\n(Type 'fg --help' for related documentation)\n"
        );
    }

    /// Verifies: REQ-SHELL-237. Technique: partition. Oracle: specification.
    /// Arguments read from standard input: a line each, the last without
    /// its newline kept so; NUL-separated where `path` finds a NUL in its
    /// input or `--null-in` says so (path.rst), newline-separated where it
    /// finds none; and
    /// the input whole for `string collect`, its trailing newline trimmed
    /// (string-collect.rst).
    #[test]
    fn arguments_are_read_from_the_input_by_its_delimiter() {
        assert_eq!(script("string upper < $input", Some("a\nb")).output, "A\nB");
        assert_eq!(
            script("string upper < $input", Some("a\nb\n")).output,
            "A\nB\n"
        );
        assert_eq!(
            script("path basename < $input", Some("/x/a\0/y/b\0")).output,
            "a\nb\n"
        );
        assert_eq!(
            script("path basename < $input", Some("/x/a\n/y/b")).output,
            "a\nb\n"
        );
        assert_eq!(
            script("path basename --null-in < $input", Some("/x/a\n/y/b\0")).output,
            "b\n"
        );
        assert_eq!(
            script("string collect < $input", Some("a\nb\n")).output,
            "a\nb"
        );
        assert_eq!(script("string upper < $input", Some("")).output, "");
        let unreadable = script("string upper < /; echo $status; path basename < /", None);
        assert_eq!(unreadable.output, "1\n");
    }

    /// A builtin that says how it reads its arguments.
    #[expect(clippy::unnecessary_wraps, reason = "a builtin's signature")]
    fn described(
        parser: &mut Parser,
        streams: &mut IoStreams,
        argv: &mut [&wstr],
    ) -> BuiltinResult {
        let mut next = 1;
        let arguments = Arguments::new(argv, &mut next, streams, 4096);
        streams
            .out
            .appendln(&WString::from_str(&format!("{arguments:?}")));
        let _ = parser;
        Ok(SUCCESS)
    }

    /// A builtin whose standard input is said to be redirected but has
    /// no file, which writes the arguments it is given.
    #[expect(clippy::unnecessary_wraps, reason = "a builtin's signature")]
    fn redirected_without_a_file(
        parser: &mut Parser,
        streams: &mut IoStreams,
        argv: &mut [&wstr],
    ) -> BuiltinResult {
        streams.stdin_is_directly_redirected = true;
        streams.stdin_file = None;
        let mut next = 1;
        let given: Vec<WString> = Arguments::new(argv, &mut next, streams, 4096)
            .map(|value| value.arg.into_owned())
            .collect();
        for argument in given {
            streams.out.appendln(&argument);
        }
        let _ = parser;
        Ok(SUCCESS)
    }

    /// Verifies: REQ-SHELL-237. Technique: boundary. Oracle: specification.
    /// A standard input said to be redirected that has no file -- which
    /// no script reaches: exec.rs says so only of a pipe or a redirection
    /// that opens one -- gives the command line's arguments, where fish
    /// 4.10.0 panicked ("should have stdin if redirected"); a closed input
    /// (`<&-`) is no redirection, and the arguments are the command
    /// line's too.
    #[test]
    fn an_input_without_a_file_gives_the_command_line_s_arguments() {
        assert_eq!(
            run(redirected_without_a_file, &["r", "a", "b"]).output,
            "a\nb\n"
        );
        let closed = script("string upper x <&-; string upper <&-; echo $status", None);
        assert_eq!(closed.output, "X\n1\n", "{closed:?}");
    }

    /// Verifies: REQ-SHELL-237. Technique: partition. Oracle: specification.
    /// Arguments are described by where they end.
    #[test]
    fn arguments_are_described_by_where_they_end() {
        assert_eq!(
            run(described, &["d", "a"]).output,
            "Arguments { split_behaviour: Newline, .. }\n"
        );
    }

    /// A builtin that reads its second argument as a process ID.
    fn pid_of(parser: &mut Parser, streams: &mut IoStreams, argv: &mut [&wstr]) -> BuiltinResult {
        let pid = parse_pid(streams, argv[0], argv[1])?;
        streams.out.appendln(&sprintf!("%d", pid.as_pid_t()));
        let _ = parser;
        Ok(SUCCESS)
    }

    /// A builtin that reads its second argument as a process ID or 0.
    fn pid_or_none(
        parser: &mut Parser,
        streams: &mut IoStreams,
        argv: &mut [&wstr],
    ) -> BuiltinResult {
        let pid = parse_pid_may_be_zero(streams, argv[0], argv[1])?;
        streams
            .out
            .appendln(&sprintf!("%d", pid.map_or(0, |pid| pid.as_pid_t())));
        let _ = parser;
        Ok(SUCCESS)
    }

    /// Verifies: REQ-SHELL-238. Technique: boundary. Oracle: specification.
    /// A process ID is a positive number; 0 is none where a builtin allows
    /// it (wait.rst, disown.rst); anything else is refused, said.
    #[test]
    fn a_process_id_is_a_positive_number() {
        let answered = |output: &str| Answer {
            output: output.to_owned(),
            error: String::new(),
            status: 0,
        };
        let refused = |argument: &str| Answer {
            output: String::new(),
            error: format!("p: '{argument}' is not a valid process ID\n"),
            status: STATUS_INVALID_ARGS,
        };
        assert_eq!(run(pid_of, &["p", "1"]), answered("1\n"));
        assert_eq!(run(pid_of, &["p", "0"]), refused("0"));
        assert_eq!(run(pid_of, &["p", "-3"]), refused("-3"));
        assert_eq!(run(pid_of, &["p", "x"]), refused("x"));
        assert_eq!(run(pid_or_none, &["p", "0"]), answered("0\n"));
        assert_eq!(run(pid_or_none, &["p", "7"]), answered("7\n"));
        assert_eq!(run(pid_or_none, &["p", "-1"]), refused("-1"));
    }

    /// A builtin that says what `--color`'s value, its second argument,
    /// makes of its output.
    fn coloured(parser: &mut Parser, streams: &mut IoStreams, argv: &mut [&wstr]) -> BuiltinResult {
        let colour = Colour::read(streams, argv[0], argv[1])?;
        let enabled = colour.enabled(streams);
        streams
            .out
            .appendln(&sprintf!("%s", if enabled { "yes" } else { "no" }));
        let _ = parser;
        Ok(SUCCESS)
    }

    /// Verifies: REQ-SHELL-240. Technique: partition. Oracle: specification.
    /// `--color`'s values: `always`, `never`, `auto` -- the latter
    /// colouring only a terminal, which a test's output is not -- and any
    /// other refused with the three named.
    #[test]
    fn the_colour_option_takes_its_three_values() {
        assert_eq!(run(coloured, &["c", "always"]).output, "yes\n");
        assert_eq!(run(coloured, &["c", "never"]).output, "no\n");
        assert_eq!(run(coloured, &["c", "auto"]).output, "no\n");
        assert_eq!(Colour::default(), Colour::Auto);
        let refused = run(coloured, &["c", "sometimes"]);
        assert_eq!(
            refused.error,
            "c: Invalid value for '--color' option: 'sometimes'. Expected 'always', 'never', or \
             'auto'\n"
        );
        assert_eq!(refused.status, STATUS_INVALID_ARGS);
    }

    /// Verifies: REQ-SHELL-236. Technique: partition. Oracle: specification.
    /// A numeric status made an ending and read back: 0 a plain success,
    /// any other a failure of that status.
    #[test]
    fn a_numeric_status_and_an_ending_are_one() {
        for code in [0, 1, 2, 121, 255] {
            let ending = BuiltinResult::from_dynamic(code);
            assert_eq!(ending.builtin_status_code(), code);
            assert_eq!(ending.is_ok(), code == 0);
        }
    }

    /// Verifies: REQ-SHELL-236. Technique: partition. Oracle: specification.
    /// A success that keeps the status before it has no status of its own:
    /// asking it for one is a fault of the caller, said.
    #[test]
    #[should_panic(expected = "a success that keeps the status before it has no status of its own")]
    fn a_kept_status_has_no_numeric_status() {
        let kept: Result<Success, ErrorCode> = Ok(Success {
            preserve_failure_exit_status: true,
        });
        let _: c_int = kept.builtin_status_code();
    }
}
