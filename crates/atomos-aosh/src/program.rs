// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//
// The main loop of the atomos Shell (fish adopted), moved from fish's
// src/bin/fish.rs into the library so that the program is one call.
//! Follows `fish-shell`: `src/bin/fish.rs`; moved into the library as the
//! program's one call; the embedded configuration and the message catalogue's
//! look-up cut, English only.

/*
Copyright (C) 2005-2008 Axel Liljencrantz

This program is free software; you can redistribute it and/or modify
it under the terms of the GNU General Public License version 2 as
published by the Free Software Foundation.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program; if not, write to the Free Software
Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA
*/

//! The program `aosh` from its start to its exit: its options, the
//! configuration it reads (the language's own, the system's in `/etc/aosh`,
//! the person's in `~/.config/aosh`), the commands, script or terminal it
//! runs, and its exit status -- or the signal that ended it, raised again so
//! that its parent sees it. A module of its own so that the program is one
//! call ([`main`]) and its decisions are tested with the library.

use std::env;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::ops::ControlFlow;
use std::os::unix::prelude::*;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use atomos_aosh_common::{escape, save_term_foreground_process_group};
use atomos_aosh_wgetopt::{ArgType, WGetopter, WOption, wopt};
use atomos_aosh_widestring::{osstr2wcstring, wcs2bytes};
use atomos_syscall::fs::Access;
use libc::{STDERR_FILENO, STDIN_FILENO};
use nix::sys::resource::{UsageWho, getrusage};
use nix::sys::signal::{Signal, raise};
use nix::sys::time::TimeVal;
use nix::unistd::getpid;

use crate::builtins::{
    Error, Page, STATUS_CMD_ERROR, STATUS_CMD_OK, STATUS_CMD_UNKNOWN, page, version_string,
};
use crate::common::{PROFILING_ACTIVE, PROGRAM_NAME};
use crate::env::config_paths::ConfigPaths;
use crate::env::{EnvMode, EnvStack, Environment as _, Statuses, env_init};
use crate::error_format;
use crate::event::{self, Event};
use crate::fds::heightenise_fd;
use crate::flog::{self, activate_flog_categories_by_pattern, flog, flogf, set_flog_file_fd};
use crate::history::{self, start_private_mode};
use crate::io::{FdOutputStream, IoChain, OutputStream};
use crate::nix::isatty;
use crate::panic::panic_handler;
use crate::parse_constants::{ParseErrorList, ParseTreeFlags};
use crate::parse_tree::ParsedSource;
use crate::parse_util::detect_parse_errors_in_ast;
use crate::parser::{BlockType, CancelBehaviour, Parser, ParserEnvSetMode};
use crate::path::{ValidatedPath, path_get_config};
use crate::prelude::*;
use crate::proc::{
    Pid, get_login, is_interactive_session, mark_login, mark_no_exec, proc_init,
    set_interactive_session,
};
use crate::reader::{reader_exit_signal, reader_init, reader_read, term_copy_modes};
use crate::signal::{signal_clear_cancel, signal_reset_handlers, signal_unblock_all};
use crate::wutil::waccess;
use crate::{ast, function, threads, topic_monitor};

/// What the command line asked of the program.
#[derive(Debug, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is one independent switch of `doc_src/cmds/aosh.rst`, set by its own option"
)]
struct Options {
    /// The feature flags the command line sets (`--features`).
    features: WString,
    /// The file the debug output goes to (`--debug-output`).
    debug_output: Option<OsString>,
    /// The file the profile goes to (`--profile`), or none for no profile.
    profile_output: Option<OsString>,
    /// The file the start's profile goes to (`--profile-startup`).
    profile_startup_output: Option<OsString>,
    /// Commands run in place of an interactive session (`--command`).
    batch_commands: Vec<OsString>,
    /// Commands run after the configuration was read (`--init-command`).
    postconfig_commands: Vec<OsString>,
    /// Whether the program's resource usage is printed at its exit.
    print_rusage_self: bool,
    /// Whether no configuration is read (`--no-config`).
    no_config: bool,
    /// Whether commands are only parsed, not run (`--no-execute`).
    no_exec: bool,
    /// Whether this is a login shell (`--login`, or `-` before its name).
    is_login: bool,
    /// Whether this is an interactive session (`--interactive`).
    is_interactive_session: bool,
    /// Whether history is neither read nor written (`--private`).
    enable_private_mode: bool,
}

/// The milliseconds a time value of the resource usage holds.
fn milliseconds(time: TimeVal) -> i64 {
    time.tv_sec() * 1000 + time.tv_usec() / 1000
}

/// Prints the program's own resource usage (`--print-rusage-self`).
fn print_rusage_self() {
    let usage = match getrusage(UsageWho::RUSAGE_SELF) {
        Ok(usage) => usage,
        Err(error) => {
            eprintf!("aosh: cannot read the resource usage: %s\n", error.desc());
            return;
        }
    };
    let user_time = milliseconds(usage.user_time());
    let system_time = milliseconds(usage.system_time());
    eprintf!("  rusage self:\n");
    eprintf!("      user time: %s ms\n", user_time.to_string());
    eprintf!("       sys time: %s ms\n", system_time.to_string());
    eprintf!(
        "     total time: %s ms\n",
        (user_time + system_time).to_string()
    );
    eprintf!("        max rss: %s KiB\n", usage.max_rss().to_string());
    eprintf!("        signals: %s\n", usage.signals().to_string());
}

/// Sources `config.fish` in `directory`, and says whether it could be read.
/// A missing or unreadable file is passed over (logged in the `config`
/// category): the file is the person's or the system's to write.
fn source_config_in_directory(parser: &mut Parser, directory: &wstr) -> bool {
    // The readability may change between this test and the `source`: no
    // security question here, as the file is read with the person's rights.
    let config_pathname = directory.to_owned() + L!("/config.fish");
    let escaped_pathname = escape(directory) + L!("/config.fish");
    if waccess(&config_pathname, Access::READ_OK).is_err() {
        flogf!(
            config,
            "not sourcing %s (not readable or does not exist)",
            escaped_pathname
        );
        return false;
    }
    flog!(config, "sourcing", escaped_pathname);

    let command: WString = L!("builtin source ").to_owned() + escaped_pathname.as_utfstr();
    parser.libdata_mut().within_fish_init = true;
    _ = parser.eval(&command, &IoChain::new());
    parser.libdata_mut().within_fish_init = false;
    true
}

/// Reads the configuration in its order: the language's own `config.fish`
/// in the data directory, the system's in `/etc/aosh`, then the person's in
/// the Shell's configuration directory.
fn read_init(parser: &mut Parser, paths: &ConfigPaths) {
    // The language's own configuration sets the paths functions and
    // completions are found on and the key bindings: a Shell without it
    // still runs, but not as its documentation says, so a person is told
    // (upstream could not miss it, as it embedded the file).
    let data = paths.data.as_deref().map(osstr2wcstring);
    let read = data
        .as_deref()
        .is_some_and(|data| source_config_in_directory(parser, data));
    if !read {
        let place = data.unwrap_or_else(|| L!("(no data directory)").to_owned());
        eprintf!(
            "aosh: warning: %s/config.fish cannot be read: the language's own functions, completions and key bindings are missing\n",
            place
        );
    }

    source_config_in_directory(parser, &osstr2wcstring(&paths.sysconf));

    let ValidatedPath { path, ok } = path_get_config();
    if ok {
        source_config_in_directory(parser, path);
    }
}

/// Runs each of `commands`; a command that does not parse is reported with
/// its place and makes the result the status of an unknown command.
fn run_command_list(parser: &mut Parser, commands: &[OsString]) -> Result<(), libc::c_int> {
    let mut result = Ok(());
    for command in commands {
        let text = osstr2wcstring(command);
        let mut errors = ParseErrorList::new();
        let tree = ast::parse(&text, ParseTreeFlags::default(), Some(&mut errors));
        let errored =
            tree.errored() || detect_parse_errors_in_ast(&tree, &text, Some(&mut errors)).is_err();
        if errored {
            let backtrace = parser.get_backtrace(&text, &errors);
            eprintf!("%s", backtrace);
            // fish's status for a command list that does not parse.
            result = Err(STATUS_CMD_UNKNOWN);
        } else {
            let source = Arc::new(ParsedSource::new(text, tree));
            _ = parser.eval_parsed_source(&source, &IoChain::new(), None, BlockType::Top);
            result = Ok(());
        }
    }
    result
}

/// The option `--print-rusage-self`'s character (it has no short form).
const RUSAGE_ARG: char = '\u{1}';
/// The option `--print-debug-categories`'s character.
const PRINT_DEBUG_CATEGORIES_ARG: char = '\u{2}';
/// The option `--profile-startup`'s character.
const PROFILE_STARTUP_ARG: char = '\u{3}';

/// The short options, `+` so that the first argument that is no option
/// ends them (a script's own options are its own).
const SHORT_OPTS: &wstr = L!("+hPilNnvc:C:p:d:f:D:o:");

/// The long options.
const LONG_OPTS: &[WOption<'static>] = &[
    wopt(L!("command"), ArgType::RequiredArgument, 'c'),
    wopt(L!("init-command"), ArgType::RequiredArgument, 'C'),
    wopt(L!("features"), ArgType::RequiredArgument, 'f'),
    wopt(L!("debug"), ArgType::RequiredArgument, 'd'),
    wopt(L!("debug-output"), ArgType::RequiredArgument, 'o'),
    wopt(L!("debug-stack-frames"), ArgType::RequiredArgument, 'D'),
    wopt(L!("interactive"), ArgType::NoArgument, 'i'),
    wopt(L!("login"), ArgType::NoArgument, 'l'),
    wopt(L!("no-config"), ArgType::NoArgument, 'N'),
    wopt(L!("no-execute"), ArgType::NoArgument, 'n'),
    wopt(L!("print-rusage-self"), ArgType::NoArgument, RUSAGE_ARG),
    wopt(
        L!("print-debug-categories"),
        ArgType::NoArgument,
        PRINT_DEBUG_CATEGORIES_ARG,
    ),
    wopt(L!("profile"), ArgType::RequiredArgument, 'p'),
    wopt(
        L!("profile-startup"),
        ArgType::RequiredArgument,
        PROFILE_STARTUP_ARG,
    ),
    wopt(L!("private"), ArgType::NoArgument, 'P'),
    wopt(L!("help"), ArgType::NoArgument, 'h'),
    wopt(L!("version"), ArgType::NoArgument, 'v'),
];

/// The page `aosh --help` prints, compiled in from `doc_src/cmds/aosh.rst`.
const HELP: &Page = page("aosh");

/// Writes a refusal of the option at `argument` to standard error.
fn refuse_option(message: &wstr, argument: &wstr) {
    error_format!(message, argument)
        .cmd(L!("aosh"))
        .append_to_message('\n')
        .write_to(&mut OutputStream::Fd(FdOutputStream::new(STDERR_FILENO)));
}

/// Prints each debug category with its description (`--print-debug-categories`).
fn print_debug_categories() {
    let categories = flog::categories::all_categories();
    let name_width = categories
        .iter()
        .map(|category| category.name.len())
        .max()
        .unwrap_or_default()
        + 2;
    for category in &categories {
        printf!("%-*s %s\n", name_width, category.name, category.description);
    }
}

/// Reads the options in `arguments` into `options`: the index of the first
/// argument that is no option, or the status to exit with at once (an
/// option that only prints, or one refused). `--help` and `--version`
/// print through `out`, which writes standard output where the program
/// runs.
fn parse_options(
    arguments: &[WString],
    options: &mut Options,
    out: &mut dyn FnMut(&str),
) -> ControlFlow<i32, usize> {
    let mut shim_arguments: Vec<&wstr> = arguments.iter().map(AsRef::as_ref).collect();
    let mut getopt = WGetopter::new(SHORT_OPTS, LONG_OPTS, &mut shim_arguments);
    while let Some(option) = getopt.next_opt() {
        // wgetopt hands an option with a required argument its argument, or
        // answers ':' for a missing one: the text is there wherever it is read.
        let argument = getopt.woptarg.unwrap_or_default();
        let as_path = || OsString::from_vec(wcs2bytes(argument));
        match option {
            'c' => options.batch_commands.push(as_path()),
            'C' => options.postconfig_commands.push(as_path()),
            'd' => {
                activate_flog_categories_by_pattern(argument);
                for category in flog::categories::all_categories() {
                    if category.enabled.load(Ordering::Relaxed) {
                        printf!("Debug enabled for category: %s\n", category.name);
                    }
                }
            }
            'o' => options.debug_output = Some(as_path()),
            'f' => options.features = argument.to_owned(),
            'h' => {
                out(HELP.text);
                return ControlFlow::Break(0);
            }
            'i' => options.is_interactive_session = true,
            'l' => options.is_login = true,
            'N' => {
                options.no_config = true;
                // No configuration implies private mode: no history is saved.
                options.enable_private_mode = true;
            }
            'n' => options.no_exec = true,
            RUSAGE_ARG => options.print_rusage_self = true,
            PRINT_DEBUG_CATEGORIES_ARG => {
                print_debug_categories();
                return ControlFlow::Break(0);
            }
            // Profiling starts after the start is done.
            'p' => options.profile_output = Some(as_path()),
            PROFILE_STARTUP_ARG => {
                // The start's profile starts at once.
                options.profile_startup_output = Some(as_path());
                PROFILING_ACTIVE.store(true);
            }
            'P' => options.enable_private_mode = true,
            'v' => {
                out(&format!("{}\n", version_string("aosh")));
                return ControlFlow::Break(0);
            }
            // fish accepts the option and does nothing with it.
            'D' => {}
            '?' => {
                refuse_option(Error::UNKNOWN_OPT, &arguments[getopt.wopt_index - 1]);
                return ControlFlow::Break(1);
            }
            ':' => {
                refuse_option(Error::MISSING_OPT_ARG, &arguments[getopt.wopt_index - 1]);
                return ControlFlow::Break(1);
            }
            _ => {
                refuse_option(Error::UNEXP_OPT_ARG, &arguments[getopt.wopt_index - 1]);
                return ControlFlow::Break(1);
            }
        }
    }
    let first_operand = getopt.wopt_index;

    // A name beginning with a dash makes a login shell.
    options.is_login |= arguments.first().is_some_and(|name| name.char_at(0) == '-');

    // An interactive session where no command or file is given and standard
    // input is a terminal; `--interactive` makes one in any case.
    if options.batch_commands.is_empty() && first_operand == arguments.len() && isatty(STDIN_FILENO)
    {
        set_interactive_session(true);
    }
    ControlFlow::Continue(first_operand)
}

/// The program `aosh`: runs it to its end and exits the process with its
/// status, or by the signal that ended it.
pub fn main() -> ! {
    // The program's name is set once, here, before anything reads it.
    _ = PROGRAM_NAME.set(L!("aosh"));
    panic_handler(throwing_main)
}

/// Opens the debug output named by `--debug-output` or `$FISH_DEBUG_OUTPUT`;
/// false where it cannot be opened, which ends the start.
fn open_debug_output(path: &OsStr) -> bool {
    match File::options()
        .write(true)
        .truncate(true)
        .create(true)
        .open(path)
    {
        Ok(file) => {
            // Rust opens files close-on-exec.
            set_flog_file_fd(file.into_raw_fd());
            true
        }
        Err(error) => {
            eprintf!("Could not open file %s\n", format!("{path:?}"));
            eprintf!("%s\n", error);
            false
        }
    }
}

/// Runs the script file `arguments[first_operand]` with the arguments after
/// it as `$argv`.
fn run_script_file(
    parser: &mut Parser,
    arguments: &[WString],
    first_operand: usize,
) -> Result<(), libc::c_int> {
    let filename = &arguments[first_operand];
    let bytes = wcs2bytes(filename);
    let path = OsStr::from_bytes(&bytes);
    // Rust opens files close-on-exec.
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) => {
            flogf!(
                error,
                L!("Error reading script file '%s':"),
                path.to_string_lossy()
            );
            eprintf!("%s\n", error);
            return Err(STATUS_CMD_ERROR);
        }
    };
    let Ok(file) = heightenise_fd(file.into(), true).map(File::from) else {
        return Err(STATUS_CMD_ERROR);
    };
    parser.set_var(
        L!("argv"),
        ParserEnvSetMode::default(),
        arguments[first_operand + 1..].to_vec(),
    );
    let _filename_push = parser
        .current_filename
        .scoped_replace(Some(Arc::new(filename.clone())));
    let result = reader_read(parser, file.as_raw_fd(), &IoChain::new());
    if result.is_err() {
        flog!(
            warning,
            sprintf!("Error while reading file %s", path.to_string_lossy())
        );
    }
    result
}

/// The program from its options to its exit status.
fn throwing_main() -> i32 {
    signal_unblock_all();
    topic_monitor::init();
    threads::init();

    // `$FISH_DEBUG` names debug categories beside the ones `--debug` names.
    if let Some(debug_categories) = env::var_os("FISH_DEBUG") {
        activate_flog_categories_by_pattern(&osstr2wcstring(debug_categories));
    }

    let arguments: Vec<WString> = env::args_os().map(osstr2wcstring).collect();
    let mut options = Options::default();
    let first_operand =
        match parse_options(&arguments, &mut options, &mut |text| printf!("%s", text)) {
            ControlFlow::Continue(first_operand) => first_operand,
            ControlFlow::Break(status) => return status,
        };

    // `--debug-output` before `$FISH_DEBUG_OUTPUT`; an empty argument names
    // no file and the variable is not read then (as fish 4.10.0).
    let debug_output = options
        .debug_output
        .take()
        .or_else(|| env::var_os("FISH_DEBUG_OUTPUT"));
    if let Some(path) = debug_output
        && !open_debug_output(&path)
    {
        return 1;
    }

    let config_paths = apply_options(&mut options);
    let environment = EnvStack::globals().create_child(true /* dispatches_var_changes */);
    let parser = &mut Parser::new(environment, CancelBehaviour::Clear);
    configure(parser, &options, config_paths.as_ref());
    let Some(result) = run(parser, &mut options, &arguments, first_operand) else {
        return libc::EXIT_FAILURE;
    };
    finish(parser, &options, result)
}

/// Puts the options into effect for the whole process, and, where the Shell
/// is to run commands, finds its places and starts its environment there.
fn apply_options(options: &mut Options) -> Option<ConfigPaths> {
    // Commands are always run in an interactive session.
    if options.is_interactive_session && options.no_exec {
        flog!(
            warning,
            L!("Can not use the no-execute mode when running an interactive session")
        );
        options.no_exec = false;
    }
    if options.is_login {
        mark_login();
    }
    if options.no_exec {
        mark_no_exec();
    }
    if options.is_interactive_session {
        set_interactive_session(true);
    }
    if options.enable_private_mode {
        start_private_mode(EnvStack::globals());
    }

    // The terminal's foreground process group is kept (and given back at the
    // exit) only in an interactive session (fish-shell issue 197 and
    // fish-shell issue 1002).
    if is_interactive_session() {
        save_term_foreground_process_group();
    }

    // A Shell that runs nothing needs no configuration.
    let config_paths = (!options.no_exec).then(|| {
        let config_paths = ConfigPaths::new();
        env_init(&config_paths, options.no_config);
        config_paths
    });

    // The feature flags early, as the rest of the start may depend on them:
    // the environment's, then the command line's, which take precedence.
    if let Some(features) = EnvStack::globals().get(L!("fish_features")) {
        for feature in features.as_list() {
            atomos_aosh_feature_flags::set_from_string(feature.as_utfstr());
        }
    }
    atomos_aosh_feature_flags::set_from_string(options.features.as_utfstr());
    proc_init();
    reader_init(true);
    config_paths
}

/// Reads the configuration into `parser` (or, without one, sets the
/// default key bindings of an interactive session) and readies the
/// profile; the start leaves no status behind.
fn configure(parser: &mut Parser, options: &Options, config_paths: Option<&ConfigPaths>) {
    parser.set_syncs_uvars(!options.no_config);
    if let Some(paths) = config_paths
        && !options.no_config
    {
        read_init(parser, paths);
    }

    if is_interactive_session() && options.no_config && !options.no_exec {
        parser.set_one(
            L!("fish_key_bindings"),
            ParserEnvSetMode::new(EnvMode::UNEXPORT),
            L!("fish_default_key_bindings").to_owned(),
        );
        if function::exists(L!("fish_default_key_bindings"), parser) {
            _ = run_command_list(parser, &[OsString::from("fish_default_key_bindings")]);
        }
    }

    // The configuration may have changed the terminal's modes.
    term_copy_modes();

    // The start's commands leave no status behind (fish-shell issue 635).
    parser.set_last_statuses(Statuses::just(STATUS_CMD_OK));

    if let Some(path) = &options.profile_startup_output
        && options.profile_startup_output != options.profile_output
    {
        parser.flush_profiling(path);
    }
    PROFILING_ACTIVE.store(options.profile_output.is_some());
}

/// Runs what the program was given: the commands after the configuration,
/// then the commands, the script, or standard input; none where it ends at
/// once (no-execute mode at a terminal without a script).
fn run(
    parser: &mut Parser,
    options: &mut Options,
    arguments: &[WString],
    first_operand: usize,
) -> Option<Result<(), libc::c_int>> {
    // The commands after the configuration; their status is the next
    // command's, never the program's.
    if !options.postconfig_commands.is_empty() {
        _ = run_command_list(parser, &options.postconfig_commands);
    }

    // A cancellation the start received ends nothing that follows (fish-shell issue 9024).
    signal_clear_cancel();

    if !options.batch_commands.is_empty() {
        if get_login() {
            // A display manager that takes the Shell for bash (openSUSE's)
            // runs `exec "$@"`: its arguments are quoted into the command.
            xdm_login_command(&mut options.batch_commands, &arguments[first_operand..]);
        }
        // The arguments after the options are `$argv`; `$0` is not set.
        parser.set_var(
            L!("argv"),
            ParserEnvSetMode::default(),
            arguments[first_operand..].to_vec(),
        );
        let result = run_command_list(parser, &options.batch_commands);
        parser.libdata_mut().exit_current_script = false;
        Some(result)
    } else if first_operand == arguments.len() {
        // Read commands from standard input, a terminal or not.
        if options.no_exec && isatty(STDIN_FILENO) {
            flog!(
                error,
                "no-execute mode enabled and no script given. Exiting"
            );
            return None;
        }
        Some(reader_read(parser, STDIN_FILENO, &IoChain::new()))
    } else {
        Some(run_script_file(parser, arguments, first_operand))
    }
}

/// The program's exit: its exit events, its profile and its history
/// written, then the deferred signal raised or the exit status returned.
fn finish(parser: &mut Parser, options: &Options, result: Result<(), libc::c_int>) -> i32 {
    let exit_status = if result.is_err() {
        STATUS_CMD_UNKNOWN
    } else {
        parser.last_status()
    };

    event::fire(
        parser,
        Event::process_exit(Pid::from_nullable_pid_unchecked(getpid()), exit_status),
    );
    event::fire_generic(
        parser,
        L!("fish_exit").to_owned(),
        vec![exit_status.to_wstring()],
    );

    if let Some(profile_output) = &options.profile_output {
        parser.flush_profiling(profile_output);
    }

    history::save_all();

    // A fatal signal the reader deferred is raised again, its handler reset
    // first, so that the parent sees the program ended by it.
    if let Ok(signal) = Signal::try_from(reader_exit_signal()) {
        signal_reset_handlers();
        _ = raise(signal);
    }

    if options.print_rusage_self {
        print_rusage_self();
    }

    exit_status
}

/// `text` in single quotes, its backslashes and single quotes escaped.
fn single_quoted(text: &wstr) -> OsString {
    let mut result = OsString::with_capacity(text.len() + 2);
    result.push("'");
    for character in text.chars() {
        if matches!(character, '\\' | '\'') {
            result.push("\\");
        }
        result.push(character.to_string());
    }
    result.push("'");
    result
}

/// Where the only command is `exec "$@"` or `exec "${@}"` (a display manager
/// taking the Shell for bash, fish-shell issue 367), replaces it by `exec` and
/// each argument after the first quoted.
fn xdm_login_command(commands: &mut [OsString], arguments: &[WString]) {
    let [command] = commands else {
        return;
    };
    if command != "exec \"${@}\"" && command != "exec \"$@\"" {
        return;
    }
    let mut replaced = OsString::from("exec");
    for argument in arguments.iter().skip(1) {
        replaced.push(" ");
        replaced.push(single_quoted(argument));
    }
    *command = replaced;
}

#[cfg(test)]
mod tests {
    mod options {
        use std::ffi::OsString;
        use std::ops::ControlFlow;

        use crate::builtins::page;
        use crate::prelude::*;
        use crate::program::{Options, milliseconds, parse_options};

        /// The options `arguments` (after the program's name) set, or the
        /// status they end the program with.
        fn parsed(arguments: &[&str]) -> (ControlFlow<i32, usize>, Options) {
            let arguments: Vec<WString> = std::iter::once("aosh")
                .chain(arguments.iter().copied())
                .map(WString::from_str)
                .collect();
            let mut options = Options::default();
            let flow = parse_options(&arguments, &mut options, &mut |_| {});
            (flow, options)
        }

        /// Verifies: REQ-SHELL-297. Technique: partition. Oracle: fish's
        /// `doc_src/cmds/aosh.rst` (the options and what each sets).
        #[test]
        fn each_option_sets_what_the_manual_says() {
            let _serial = crate::tests::prelude::serial();
            let (flow, options) = parsed(&[
                "-c",
                "echo a",
                "--init-command=echo b",
                "-l",
                "-i",
                "-n",
                "--print-rusage-self",
                "--features=qmark-noglob",
                "-p",
                "profile",
                "--debug-output=debug",
                "-D",
                "3",
                "operand",
            ]);
            assert_eq!(flow, ControlFlow::Continue(14));
            assert_eq!(options.batch_commands, [OsString::from("echo a")]);
            assert_eq!(options.postconfig_commands, [OsString::from("echo b")]);
            assert!(options.is_login && options.is_interactive_session && options.no_exec);
            assert!(options.print_rusage_self);
            assert_eq!(options.features, "qmark-noglob");
            assert_eq!(options.profile_output, Some(OsString::from("profile")));
            assert_eq!(options.debug_output, Some(OsString::from("debug")));
            assert!(!options.no_config && !options.enable_private_mode);
        }

        /// Verifies: REQ-SHELL-297. Technique: partition. Oracle: fish's
        /// `doc_src/cmds/aosh.rst` (`--no-config` implies private mode;
        /// `--private`; a name beginning with a dash is a login shell).
        #[test]
        fn no_config_implies_private_mode_and_a_dashed_name_a_login() {
            let _serial = crate::tests::prelude::serial();
            let (_, options) = parsed(&["-N"]);
            assert!(options.no_config && options.enable_private_mode);
            let (_, options) = parsed(&["--private"]);
            assert!(!options.no_config && options.enable_private_mode);
            let mut options = Options::default();
            let flow = parse_options(&[WString::from_str("-aosh")], &mut options, &mut |_| {});
            assert_eq!(flow, ControlFlow::Continue(1));
            assert!(options.is_login);
        }

        /// Verifies: REQ-SHELL-297. Technique: partition. Oracle: fish's
        /// `doc_src/cmds/aosh.rst` (options end at the first operand; a
        /// script's own options are its own).
        #[test]
        fn the_first_operand_ends_the_options() {
            let _serial = crate::tests::prelude::serial();
            let (flow, options) = parsed(&["script.fish", "-c", "echo"]);
            assert_eq!(flow, ControlFlow::Continue(1));
            assert_eq!(options.batch_commands, Vec::<OsString>::new());
        }

        /// Verifies: REQ-SHELL-297. Technique: partition. Oracle: fish's
        /// `doc_src/cmds/aosh.rst` (an unknown option, a missing argument
        /// and an argument to an option that takes none end with status 1).
        #[test]
        fn a_refused_option_ends_the_program_with_status_one() {
            let _serial = crate::tests::prelude::serial();
            for arguments in [["--unknown"], ["-c"], ["--login=yes"]] {
                assert_eq!(parsed(&arguments).0, ControlFlow::Break(1), "{arguments:?}");
            }
        }

        /// Verifies: REQ-SHELL-297, REQ-SHELL-478. Technique: partition. Oracle:
        /// `doc_src/cmds/aosh.rst` (`--version`, `--help` and
        /// `--print-debug-categories` print and end with status 0, before
        /// any configuration is read).
        #[test]
        fn the_printing_options_end_the_program_with_status_zero() {
            let _serial = crate::tests::prelude::serial();
            for asked in ["--version", "--help", "-h", "--print-debug-categories"] {
                let (flow, options) = parsed(&[asked]);
                assert_eq!(flow, ControlFlow::Break(0), "{asked}");
                assert_eq!(options.batch_commands, Vec::<OsString>::new(), "{asked}");
            }
        }

        /// Verifies: REQ-SHELL-478. Technique: partition. Oracle: `doc_src/cmds/aosh.rst` as the Shell compiles it in --
        /// `--help` and `-h` print the program's page and nothing else,
        /// `--version` atomos-version's line, each on the output handed in;
        /// an option that only runs prints nothing there.
        #[test]
        fn help_prints_the_program_s_page_and_version_its_line() {
            let _serial = crate::tests::prelude::serial();
            let version = format!("{}\n", crate::builtins::version_string("aosh"));
            for (asked, expected) in [
                ("--help", page("aosh").text),
                ("-h", page("aosh").text),
                ("--version", version.as_str()),
                ("-l", ""),
            ] {
                let arguments = [WString::from_str("aosh"), WString::from_str(asked)];
                let mut out = String::new();
                let _flow = parse_options(&arguments, &mut Options::default(), &mut |text| {
                    out.push_str(text);
                });
                assert_eq!(out, expected, "{asked}");
            }
            assert!(page("aosh").text.starts_with("aosh - "));
        }

        /// Verifies: REQ-SHELL-297. Technique: partition. Oracle: fish's
        /// `doc_src/cmds/aosh.rst` (`--debug` enables the named categories,
        /// `--profile-startup` profiles the start).
        #[test]
        fn debug_and_startup_profile_take_effect_at_once() {
            let _serial = crate::tests::prelude::serial();
            let (_, options) = parsed(&["--debug=config", "--profile-startup", "start"]);
            assert!(
                crate::flog::categories::config
                    .enabled
                    .load(std::sync::atomic::Ordering::Relaxed)
            );
            crate::flog::categories::config
                .enabled
                .store(false, std::sync::atomic::Ordering::Relaxed);
            assert_eq!(
                options.profile_startup_output,
                Some(OsString::from("start"))
            );
            assert!(crate::common::PROFILING_ACTIVE.load());
            crate::common::PROFILING_ACTIVE.store(false);
        }

        /// Verifies: REQ-SHELL-297. Technique: boundary. Oracle: an
        /// invariant (a second is 1000 milliseconds, a microsecond a
        /// thousandth of one).
        #[test]
        fn a_time_value_counts_whole_milliseconds() {
            assert_eq!(milliseconds(nix::sys::time::TimeVal::new(2, 345_999)), 2345);
            assert_eq!(milliseconds(nix::sys::time::TimeVal::new(0, 999)), 0);
        }
    }

    mod configuration {
        use std::path::PathBuf;

        use crate::common::BUILD_DIR;
        use crate::env::Environment as _;
        use crate::env::config_paths::ConfigPaths;
        use crate::path::path_get_config;
        use crate::prelude::*;
        use crate::program::{read_init, source_config_in_directory};
        use crate::tests::prelude::{TestParser, serial, test_init};

        /// Writes `config.fish` holding `text` into `directory`.
        fn configuration(directory: &PathBuf, text: &str) {
            std::fs::create_dir_all(directory).unwrap();
            std::fs::write(directory.join("config.fish"), text).unwrap();
        }

        /// Verifies: REQ-SHELL-296. Technique: scenario. Oracle: fish's
        /// `doc_src/language.rst` ("Configuration files": the data
        /// directory's, the system's, then the person's, in this order).
        #[test]
        fn the_languages_the_systems_and_the_persons_configuration_are_read_in_order() {
            let _serial = serial();
            test_init();
            let root = PathBuf::from(BUILD_DIR).join("aosh-read-init");
            let (data, system) = (root.join("data"), root.join("system"));
            configuration(&data, "set -g aosh_order data\n");
            configuration(&system, "set -a aosh_order system\n");
            let person = PathBuf::from(path_get_config().path.to_string());
            configuration(&person, "set -a aosh_order person\n");
            let parser = &mut TestParser::new();
            read_init(
                parser,
                &ConfigPaths {
                    sysconf: system,
                    bin: None,
                    data: Some(data),
                    man: None,
                    doc: None,
                },
            );
            std::fs::remove_file(person.join("config.fish")).unwrap();
            std::fs::remove_dir_all(&root).unwrap();
            assert_eq!(
                parser
                    .vars()
                    .get(L!("aosh_order"))
                    .map(|order| order.as_list().to_vec()),
                Some(vec![
                    L!("data").to_owned(),
                    L!("system").to_owned(),
                    L!("person").to_owned()
                ])
            );
        }

        /// Verifies: REQ-SHELL-296. Technique: partition. Oracle: fish
        /// 4.10.0's start (a configuration file that is missing is passed
        /// over and the next one read) and the change of 2026-12-29 (A1: a
        /// missing language configuration is said, "detect and warn").
        #[test]
        fn a_missing_configuration_is_passed_over_and_the_next_one_read() {
            let _serial = serial();
            test_init();
            let parser = &mut TestParser::new();
            let missing = PathBuf::from(BUILD_DIR).join("aosh-no-configuration");
            assert!(!source_config_in_directory(
                parser,
                &WString::from_str(&missing.to_string_lossy())
            ));
            let person = PathBuf::from(path_get_config().path.to_string());
            configuration(&person, "set -g aosh_after_missing read\n");
            read_init(
                parser,
                &ConfigPaths {
                    sysconf: missing,
                    bin: None,
                    data: None,
                    man: None,
                    doc: None,
                },
            );
            std::fs::remove_file(person.join("config.fish")).unwrap();
            assert_eq!(
                parser
                    .vars()
                    .get(L!("aosh_after_missing"))
                    .map(|read| read.as_string()),
                Some(L!("read").to_owned())
            );
        }
    }

    mod login {
        use std::ffi::OsString;

        use crate::prelude::*;
        use crate::program::{single_quoted, xdm_login_command};

        /// Verifies: REQ-SHELL-297. Technique: decision-table. Oracle:
        /// fish-shell issue 367 (a display manager's `exec "$@"` runs the
        /// arguments, quoted).
        #[test]
        fn exec_of_all_arguments_is_replaced_by_the_arguments_quoted() {
            let arguments = [
                WString::from_str("-c"),
                WString::from_str("startx"),
                WString::from_str("it's a\\b"),
            ];
            for written in ["exec \"$@\"", "exec \"${@}\""] {
                let mut commands = [OsString::from(written)];
                xdm_login_command(&mut commands, &arguments);
                assert_eq!(commands, [OsString::from(r"exec 'startx' 'it\'s a\\b'")]);
            }
            let mut other = [OsString::from("exec $argv")];
            xdm_login_command(&mut other, &arguments);
            assert_eq!(other, [OsString::from("exec $argv")]);
            let mut two = [OsString::from("exec \"$@\""), OsString::from("true")];
            xdm_login_command(&mut two, &arguments);
            assert_eq!(two[0], OsString::from("exec \"$@\""));
            assert_eq!(single_quoted(L!("")), OsString::from("''"));
        }
    }
}
