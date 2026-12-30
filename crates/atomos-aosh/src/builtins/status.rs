// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/status.rs`; the message catalogue's
//! look-up and the embedded files cut, the data directory's files read from
//! disk, its subcommands typed and tests added.
//!
//! The `status` builtin: what the Shell says of itself -- whether it is
//! interactive, a login Shell, in a block or a command substitution; its
//! job control, the running file, function, line and stack; its feature
//! flags; its build; and the files of the language's data directory
//! (`doc_src/cmds/status.rst`).

use std::collections::HashSet;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::OnceLock;

use atomos_aosh_feature_flags::{self as features, feature_test};
use atomos_aosh_util::wcsfilecmp_glob;
use atomos_aosh_widestring::{bytes2wcstring, osstr2wcstring, wcs2osstring};
use nix::unistd::AccessFlags;

use super::prelude::*;
use crate::builtins;
use crate::common::get_program_name;
use crate::env::config_paths::{FishPath, get_fish_path, language_data};
use crate::error_format;
use crate::proc::{
    JobControl, get_job_control_mode, get_login, is_interactive_session, set_job_control_mode,
};
use crate::reader::reader_in_interactive_read;
use crate::tty_handoff::{TERMINAL_OS_NAME, get_scroll_content_up_capability, xtversion};
use crate::wutil::{self, waccess, wbasename, wdirname, wrealpath};

/// A subcommand of `status`.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Subcommand {
    Basename,
    BuildInfo,
    CurrentCommand,
    CurrentCommandline,
    Dirname,
    Features,
    Filename,
    FishPath,
    Function,
    GetFile,
    /// A question answered by the status alone.
    Is(Question),
    LineNumber,
    ListFiles,
    JobControl,
    StackTrace,
    Terminal,
    TerminalOs,
    TestFeature,
    TestTerminalFeature,
}

/// A word that names no subcommand of `status`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct UnknownSubcommand(String);

impl std::fmt::Display for UnknownSubcommand {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "'{}' names no subcommand of status", self.0)
    }
}

impl FromStr for Subcommand {
    type Err = UnknownSubcommand;

    /// The subcommand a word names, its aliases included.
    fn from_str(word: &str) -> Result<Self, Self::Err> {
        Ok(match word {
            "basename" | "current-basename" => Self::Basename,
            "build-info" | "buildinfo" => Self::BuildInfo,
            "current-command" => Self::CurrentCommand,
            "current-commandline" => Self::CurrentCommandline,
            "dirname" | "current-dirname" => Self::Dirname,
            "features" => Self::Features,
            "filename" | "current-filename" => Self::Filename,
            "fish-path" => Self::FishPath,
            "function" | "current-function" => Self::Function,
            "get-file" => Self::GetFile,
            "is-block" => Self::Is(Question::Block),
            "is-breakpoint" => Self::Is(Question::Breakpoint),
            "is-command-substitution" => Self::Is(Question::CommandSubstitution),
            "is-full-job-control" => Self::Is(Question::FullJobControl),
            "is-interactive" => Self::Is(Question::Interactive),
            "is-interactive-job-control" => Self::Is(Question::InteractiveJobControl),
            "is-interactive-read" => Self::Is(Question::InteractiveRead),
            "is-login" => Self::Is(Question::Login),
            "is-no-job-control" => Self::Is(Question::NoJobControl),
            "line-number" | "current-line-number" => Self::LineNumber,
            "list-files" => Self::ListFiles,
            "job-control" => Self::JobControl,
            "stack-trace" | "print-stack-trace" => Self::StackTrace,
            "terminal" => Self::Terminal,
            "terminal-os" => Self::TerminalOs,
            "test-feature" => Self::TestFeature,
            "test-terminal-feature" => Self::TestTerminalFeature,
            _ => return Err(UnknownSubcommand(word.to_owned())),
        })
    }
}

impl Subcommand {
    /// How many arguments the subcommand takes, where `status` holds the
    /// count before it runs; none for `job-control`, whose count depends on
    /// its form, and for `features` and `list-files`, which take any.
    fn argument_count(self) -> Option<usize> {
        match self {
            Self::JobControl | Self::Features | Self::ListFiles => None,
            Self::TestFeature | Self::GetFile | Self::TestTerminalFeature => Some(1),
            _ => Some(0),
        }
    }

    /// The word the subcommand is written with.
    fn word(self) -> &'static wstr {
        match self {
            Self::Basename => L!("basename"),
            Self::BuildInfo => L!("build-info"),
            Self::CurrentCommand => L!("current-command"),
            Self::CurrentCommandline => L!("current-commandline"),
            Self::Dirname => L!("dirname"),
            Self::Features => L!("features"),
            Self::Filename => L!("filename"),
            Self::FishPath => L!("fish-path"),
            Self::Function => L!("function"),
            Self::GetFile => L!("get-file"),
            Self::Is(question) => question.word(),
            Self::LineNumber => L!("line-number"),
            Self::ListFiles => L!("list-files"),
            Self::JobControl => L!("job-control"),
            Self::StackTrace => L!("stack-trace"),
            Self::Terminal => L!("terminal"),
            Self::TerminalOs => L!("terminal-os"),
            Self::TestFeature => L!("test-feature"),
            Self::TestTerminalFeature => L!("test-terminal-feature"),
        }
    }
}

/// A question `status` answers by its status alone: 0 where it holds,
/// 1 where it does not.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Question {
    Block,
    Breakpoint,
    CommandSubstitution,
    FullJobControl,
    Interactive,
    InteractiveJobControl,
    InteractiveRead,
    Login,
    NoJobControl,
}

impl Question {
    /// The word the question is written with.
    fn word(self) -> &'static wstr {
        match self {
            Self::Block => L!("is-block"),
            Self::Breakpoint => L!("is-breakpoint"),
            Self::CommandSubstitution => L!("is-command-substitution"),
            Self::FullJobControl => L!("is-full-job-control"),
            Self::Interactive => L!("is-interactive"),
            Self::InteractiveJobControl => L!("is-interactive-job-control"),
            Self::InteractiveRead => L!("is-interactive-read"),
            Self::Login => L!("is-login"),
            Self::NoJobControl => L!("is-no-job-control"),
        }
    }

    /// Whether what the question asks holds of the Shell as it runs.
    fn holds(self, parser: &Parser) -> bool {
        match self {
            Self::Block => parser.is_block(),
            Self::Breakpoint => parser.is_breakpoint(),
            Self::CommandSubstitution => parser.scope().is_subshell,
            Self::FullJobControl => get_job_control_mode() == JobControl::All,
            Self::Interactive => is_interactive_session(),
            Self::InteractiveJobControl => get_job_control_mode() == JobControl::Interactive,
            Self::InteractiveRead => reader_in_interactive_read(),
            Self::Login => get_login(),
            Self::NoJobControl => get_job_control_mode() == JobControl::None,
        }
    }
}

/// The options of `status`.
struct Options {
    level: i32,
    new_job_control_mode: Option<JobControl>,
    status_cmd: Option<Subcommand>,
    print_help: bool,
}

impl Options {
    /// Sets the subcommand: true where none was set before; otherwise the
    /// two are said to be exclusive, and false.
    fn try_set_status_cmd(&mut self, subcommand: Subcommand, streams: &mut IoStreams) -> bool {
        match self.status_cmd.replace(subcommand) {
            Some(existing) => {
                error_format!(
                    builtins::Error::COMBO_EXCLUSIVE,
                    existing.word(),
                    subcommand.word(),
                )
                .cmd(L!("status"))
                .finish(streams);
                false
            }
            None => true,
        }
    }
}

impl Default for Options {
    fn default() -> Self {
        Self {
            level: 1,
            new_job_control_mode: None,
            status_cmd: None,
            print_help: false,
        }
    }
}

/// Short options for long options that have no corresponding short options.
const FISH_PATH_SHORT: char = '\x01';
/// The short stand-in of `--is-full-job-control`.
const IS_FULL_JOB_CTRL_SHORT: char = '\x02';
/// The short stand-in of `--is-interactive-job-control`.
const IS_INTERACTIVE_JOB_CTRL_SHORT: char = '\x03';
/// The short stand-in of `--is-no-job-control`.
const IS_NO_JOB_CTRL_SHORT: char = '\x04';
/// The short stand-in of `--is-interactive-read`.
const IS_INTERACTIVE_READ_SHORT: char = '\x05';

/// The short options of `status`.
const SHORT_OPTIONS: &wstr = L!("L:cbilfnhj:t");
/// The long options of `status`.
const LONG_OPTIONS: &[WOption] = &[
    wopt(L!("help"), NoArgument, 'h'),
    wopt(L!("current-filename"), NoArgument, 'f'),
    wopt(L!("current-line-number"), NoArgument, 'n'),
    wopt(L!("filename"), NoArgument, 'f'),
    wopt(L!("fish-path"), NoArgument, FISH_PATH_SHORT),
    wopt(L!("is-block"), NoArgument, 'b'),
    wopt(L!("is-command-substitution"), NoArgument, 'c'),
    wopt(
        L!("is-full-job-control"),
        NoArgument,
        IS_FULL_JOB_CTRL_SHORT,
    ),
    wopt(L!("is-interactive"), NoArgument, 'i'),
    wopt(
        L!("is-interactive-job-control"),
        NoArgument,
        IS_INTERACTIVE_JOB_CTRL_SHORT,
    ),
    wopt(
        L!("is-interactive-read"),
        NoArgument,
        IS_INTERACTIVE_READ_SHORT,
    ),
    wopt(L!("is-login"), NoArgument, 'l'),
    wopt(L!("is-no-job-control"), NoArgument, IS_NO_JOB_CTRL_SHORT),
    wopt(L!("job-control"), RequiredArgument, 'j'),
    wopt(L!("level"), RequiredArgument, 'L'),
    wopt(L!("line"), NoArgument, 'n'),
    wopt(L!("line-number"), NoArgument, 'n'),
    wopt(L!("print-stack-trace"), NoArgument, 't'),
];

/// The message for a job control mode that is none of the three.
const BUILTIN_INVALID_JOB_CONTROL_MODE: &wstr = L!("Invalid job control mode '%s'");

/// The list `status features` prints: each feature flag's name, padded to
/// one more than the longest, its state (`on` or `off`, padded to three),
/// its groups and its description, a line each.
fn features_text() -> WString {
    let width = features::METADATA
        .iter()
        .map(|metadata| metadata.name.len())
        .max()
        .unwrap_or_default()
        + 1;
    let mut text = WString::new();
    for metadata in features::METADATA {
        text.push_utfstr(metadata.name);
        text.extend(std::iter::repeat_n(' ', width - metadata.name.len()));
        text.push_str(if feature_test(metadata.flag) {
            "on "
        } else {
            "off"
        });
        text.push(' ');
        text.push_utfstr(metadata.groups);
        text.push(' ');
        text.push_utfstr(metadata.description);
        text.push('\n');
    }
    text
}

/// The subcommand an option letter (or a long option's stand-in) of
/// `status` names, or none for the options that name none.
fn flag_subcommand(flag: char) -> Option<Subcommand> {
    Some(match flag {
        'c' => Subcommand::Is(Question::CommandSubstitution),
        'b' => Subcommand::Is(Question::Block),
        'i' => Subcommand::Is(Question::Interactive),
        'l' => Subcommand::Is(Question::Login),
        'f' => Subcommand::Filename,
        'n' => Subcommand::LineNumber,
        't' => Subcommand::StackTrace,
        IS_FULL_JOB_CTRL_SHORT => Subcommand::Is(Question::FullJobControl),
        IS_INTERACTIVE_JOB_CTRL_SHORT => Subcommand::Is(Question::InteractiveJobControl),
        IS_INTERACTIVE_READ_SHORT => Subcommand::Is(Question::InteractiveRead),
        IS_NO_JOB_CTRL_SHORT => Subcommand::Is(Question::NoJobControl),
        FISH_PATH_SHORT => Subcommand::FishPath,
        _ => return None,
    })
}

/// Reads the options of `status` into `opts`, and the index of the first
/// argument after them into `optind`.
fn parse_cmd_opts(
    opts: &mut Options,
    optind: &mut usize,
    args: &mut [&wstr],
    parser: &Parser,
    streams: &mut IoStreams,
) -> BuiltinResult {
    let cmd = args[0];
    let mut w = WGetopter::new(SHORT_OPTIONS, LONG_OPTIONS, args);
    while let Some(c) = w.next_opt() {
        if let Some(subcommand) = flag_subcommand(c) {
            if !opts.try_set_status_cmd(subcommand, streams) {
                return Err(STATUS_CMD_ERROR);
            }
            continue;
        }
        match c {
            'L' => {
                // A required argument is always there: wgetopt answers ':' without one.
                let arg = w.woptarg.unwrap_or_default();
                opts.level = match fish_wcstoi(arg) {
                    Ok(level) if level >= 0 => level,
                    Err(wutil::Error::Overflow) | Ok(_) => {
                        error_format!("Invalid level value '%s'", arg)
                            .cmd(cmd)
                            .finish(streams);
                        return Err(STATUS_INVALID_ARGS);
                    }
                    Err(_) => {
                        error_format!(builtins::Error::NOT_NUMBER, arg)
                            .cmd(cmd)
                            .finish(streams);
                        return Err(STATUS_INVALID_ARGS);
                    }
                };
            }
            'j' => {
                if !opts.try_set_status_cmd(Subcommand::JobControl, streams) {
                    return Err(STATUS_CMD_ERROR);
                }
                // A required argument is always there: wgetopt answers ':' without one.
                let arg = w.woptarg.unwrap_or_default();
                let Ok(job_mode) = arg.try_into() else {
                    error_format!(BUILTIN_INVALID_JOB_CONTROL_MODE, arg)
                        .cmd(cmd)
                        .finish(streams);
                    return Err(STATUS_CMD_ERROR);
                };
                opts.new_job_control_mode = Some(job_mode);
            }
            'h' => opts.print_help = true,
            ':' => {
                builtin_missing_argument(parser, streams, cmd, None, args[w.wopt_index - 1], false);
                return Err(STATUS_INVALID_ARGS);
            }
            ';' => {
                builtin_unexpected_argument(parser, streams, cmd, args[w.wopt_index - 1], false);
                return Err(STATUS_INVALID_ARGS);
            }
            // An option `status` does not know: wgetopt gives no other answer.
            _ => {
                builtin_unknown_option(parser, streams, cmd, args[w.wopt_index - 1], false);
                return Err(STATUS_INVALID_ARGS);
            }
        }
    }

    *optind = w.wopt_index;

    Ok(SUCCESS)
}

/// The file `name` names below the language's data directory `data`,
/// where it is one of `files`, the directory's files as `files_below`
/// lists them: so `get-file` serves exactly what `list-files` lists, and
/// never a path that leaves the directory, goes through a vendor one or
/// reaches a listed file again by a link.
fn data_file(data: &Path, files: &[WString], name: &wstr) -> Option<PathBuf> {
    files
        .iter()
        .any(|file| file == name)
        .then(|| data.join(wcs2osstring(name)))
}

/// Every file of the language's data directory `data`, as its path
/// relative to it: what upstream embedded. The vendor directories other
/// packages install into are no part of it; a link is followed, as a
/// packaged file may be one, and each directory is walked once, by its
/// device and inode, so that a link that leads back up is walked no
/// further.
fn files_below(data: &Path) -> Vec<WString> {
    let mut found = vec![];
    let mut walked = HashSet::new();
    let mut pending = vec![PathBuf::new()];
    while let Some(relative) = pending.pop() {
        let Ok(directory) = std::fs::metadata(data.join(&relative)) else {
            continue;
        };
        if !walked.insert((directory.dev(), directory.ino())) {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(data.join(&relative)) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = relative.join(entry.file_name());
            if relative.as_os_str().is_empty()
                && entry.file_name().as_encoded_bytes().starts_with(b"vendor_")
            {
                continue;
            }
            match std::fs::metadata(entry.path()) {
                Ok(kind) if kind.is_dir() => pending.push(name),
                Ok(kind) if kind.is_file() => found.push(osstr2wcstring(name)),
                _ => {}
            }
        }
    }
    found
}

/// Every file the language ships in its data directory, read once per
/// process (`files_below`); none where no data directory is known.
fn data_files() -> &'static [WString] {
    static FILES: OnceLock<Vec<WString>> = OnceLock::new();
    FILES.get_or_init(|| language_data().map_or_else(Vec::new, files_below))
}

/// The files of `files` that start with each of `prefixes` (every file for
/// none), once for each prefix they start with as fish lists them, in the
/// order the Shell sorts file names.
fn listed(files: &[WString], prefixes: &[&wstr]) -> Vec<WString> {
    let every = [L!("")];
    let prefixes = if prefixes.is_empty() {
        &every[..]
    } else {
        prefixes
    };
    let mut paths: Vec<WString> = prefixes
        .iter()
        .flat_map(|prefix| files.iter().filter(move |path| path.starts_with(*prefix)))
        .cloned()
        .collect();
    paths.sort_by(|a, b| wcsfilecmp_glob(a, b));
    paths
}

/// The result of a question `status` answers by its status alone: 0 where
/// it holds, 1 where it does not.
fn answered(holds: bool) -> BuiltinResult {
    if holds {
        Ok(SUCCESS)
    } else {
        Err(STATUS_CMD_ERROR)
    }
}

/// Refuses a subcommand given other than `expected` arguments.
fn expects(
    expected: usize,
    args: &[&wstr],
    cmd: &wstr,
    subcommand: Subcommand,
    streams: &mut IoStreams,
) -> Result<(), ErrorCode> {
    if args.len() == expected {
        return Ok(());
    }
    error_format!(builtins::Error::UNEXP_ARG_COUNT, expected, args.len())
        .subcmd(cmd, subcommand.word())
        .finish(streams);
    Err(STATUS_INVALID_ARGS)
}

/// The summary's line on whether this is a login Shell.
fn login_line(login: bool) -> &'static wstr {
    if login {
        L!("This is a login shell")
    } else {
        L!("This is not a login shell")
    }
}

/// The summary `status` prints without a subcommand: whether this is a
/// login Shell, its job control, and the stack.
fn summary(parser: &Parser, streams: &mut IoStreams) {
    streams.out.appendln(login_line(get_login()));
    let job_control_mode = match get_job_control_mode() {
        JobControl::Interactive => L!("Only on interactive jobs"),
        JobControl::None => L!("Never"),
        JobControl::All => L!("Always"),
    };
    streams
        .out
        .appendln(&sprintf!("Job control: %s", job_control_mode));
    streams.out.append(&parser.stack_trace());
}

/// Runs `status`: says what its subcommand asks of the Shell, or without
/// one, the summary.
///
/// # Errors
///
/// The status 2 for an unknown option or subcommand and for a wrong count
/// of arguments, 1 for two subcommands or an invalid job control mode,
/// and 1 (2 for an unknown feature) where a question it answers by its
/// status does not hold.
pub fn status(parser: &mut Parser, streams: &mut IoStreams, args: &mut [&wstr]) -> BuiltinResult {
    let cmd = args[0];
    let count = args.len();

    let mut opts = Options::default();
    let mut optind = 0usize;
    parse_cmd_opts(&mut opts, &mut optind, args, parser, streams)?;

    if opts.print_help {
        builtin_print_help(parser, streams, cmd);
        return Ok(SUCCESS);
    }

    // If a status command hasn't already been specified via a flag check the first word.
    // Note that this can be simplified after we eliminate allowing subcommands as flags.
    if optind < count {
        let Ok(subcommand) = args[optind].to_string().parse::<Subcommand>() else {
            error_format!(builtins::Error::INVALID_SUBCMD)
                .subcmd(cmd, args[optind])
                .finish(streams);
            return Err(STATUS_INVALID_ARGS);
        };
        if !opts.try_set_status_cmd(subcommand, streams) {
            return Err(STATUS_CMD_ERROR);
        }
        optind += 1;
    }
    // Every argument that we haven't consumed already is an argument for a subcommand.
    let args = &args[optind..];

    let Some(subcommand) = opts.status_cmd else {
        summary(parser, streams);
        return Ok(SUCCESS);
    };

    if let Some(count) = subcommand.argument_count() {
        expects(count, args, cmd, subcommand, streams)?;
    }
    answer(subcommand, &opts, args, cmd, parser, streams)
}

/// `status job-control`: sets the job control mode its option or its one
/// argument names.
fn job_control(
    opts: &Options,
    args: &[&wstr],
    cmd: &wstr,
    streams: &mut IoStreams,
) -> BuiltinResult {
    // The option's form: any further argument was refused already, as an
    // unknown subcommand or as a second one.
    let job_control_mode = if let Some(mode) = opts.new_job_control_mode {
        mode
    } else {
        expects(1, args, cmd, Subcommand::JobControl, streams)?;
        let Ok(new_mode) = args[0].try_into() else {
            error_format!(BUILTIN_INVALID_JOB_CONTROL_MODE, args[0])
                .subcmd(cmd, Subcommand::JobControl.word())
                .finish(streams);
            return Err(STATUS_CMD_ERROR);
        };
        new_mode
    };
    set_job_control_mode(job_control_mode);
    Ok(SUCCESS)
}

/// The text `status build-info` prints, of the Shell's version, its target
/// and host (one line where they are one), its profile and the features
/// it was built with.
fn build_info_text(
    version: &str,
    target: &str,
    host: &str,
    profile: &str,
    built_with: &[&str],
) -> WString {
    let mut text = sprintf!("Build system: Cargo\nVersion: %s\n", version);
    if target == host {
        text.push_utfstr(&sprintf!("Target (and host): %s\n", target));
    } else {
        text.push_utfstr(&sprintf!("Target: %s\nHost: %s\n", target, host));
    }
    text.push_utfstr(&sprintf!(
        "Profile: %s\nFeatures: %s\n\n",
        profile,
        built_with.join(" ")
    ));
    text
}

/// The path `status fish-path` prints: the absolute path of the running
/// Shell, resolved where it can be and accessible, as it was found where
/// not (maybe from `$PATH`); its program name where no absolute path is
/// known.
fn fish_path_text(path: &FishPath) -> WString {
    match path {
        FishPath::Absolute(path) => {
            let path = osstr2wcstring(path);
            wrealpath(&path)
                .ok()
                .filter(|resolved| waccess(resolved, AccessFlags::F_OK).is_ok())
                .unwrap_or(path)
        }
        FishPath::LookUpInPath => get_program_name().to_owned(),
    }
}

/// The first line of the terminal's operating system's name, where the
/// terminal said one.
fn terminal_os_line(name: Option<&Option<WString>>) -> Option<&wstr> {
    let name = name?.as_deref()?;
    Some(&name[..name.chars().position(|c| c == '\n').unwrap_or(name.len())])
}

/// `status get-file`: prints the file of the language's data directory
/// `name` names, or fails where it names none.
fn get_file(name: &wstr, streams: &mut IoStreams) -> BuiltinResult {
    let Some(contents) = language_data()
        .and_then(|data| data_file(data, data_files(), name))
        .and_then(|path| std::fs::read(path).ok())
    else {
        return Err(STATUS_CMD_ERROR);
    };
    streams.out.append(&bytes2wcstring(&contents));
    Ok(SUCCESS)
}

/// Answers a subcommand whose count of arguments is held already.
fn answer(
    subcommand: Subcommand,
    opts: &Options,
    args: &[&wstr],
    cmd: &wstr,
    parser: &Parser,
    streams: &mut IoStreams,
) -> BuiltinResult {
    match subcommand {
        Subcommand::JobControl => return job_control(opts, args, cmd, streams),
        Subcommand::Features => {
            streams.out.append(&features_text());
        }
        Subcommand::TestFeature => {
            return features::METADATA
                .iter()
                .find(|metadata| metadata.name == args[0])
                // A feature not recognised gives 2, one off 1.
                .map_or(Err(2), |metadata| answered(feature_test(metadata.flag)));
        }
        Subcommand::GetFile => return get_file(args[0], streams),
        Subcommand::ListFiles => {
            let paths = listed(data_files(), args);
            for path in &paths {
                streams.out.appendln(path);
            }
            return answered(!paths.is_empty());
        }
        Subcommand::TestTerminalFeature => {
            if args[0] != "scroll-content-up" {
                error_format!("unrecognized feature '%s'", args[0])
                    .subcmd(cmd, subcommand.word())
                    .finish(streams);
                return Err(STATUS_INVALID_ARGS);
            }
            return answered(get_scroll_content_up_capability() == Some(true));
        }
        Subcommand::BuildInfo => {
            let built_with: &[&str] = &[
                #[cfg(target_feature = "crt-static")]
                "crt-static",
            ];
            streams.out.append(&build_info_text(
                crate::BUILD_VERSION,
                env!("BUILD_TARGET_TRIPLE"),
                env!("BUILD_HOST_TRIPLE"),
                env!("BUILD_PROFILE"),
                built_with,
            ));
        }
        Subcommand::Basename | Subcommand::Dirname | Subcommand::Filename => {
            let filename = parser.current_filename().unwrap_or_default();
            let shown = match (filename.is_empty(), subcommand) {
                (true, _) => L!("Standard input"),
                (false, Subcommand::Dirname) => wdirname(&filename),
                (false, Subcommand::Basename) => wbasename(&filename),
                (false, _) => &filename,
            };
            streams.out.appendln(shown);
        }
        Subcommand::Function => {
            let function = parser
                .get_function_name(opts.level)
                .unwrap_or_else(|| L!("Not a function").to_owned());
            streams.out.appendln(&function);
        }
        Subcommand::LineNumber => {
            // TBD is how to interpret the level argument when fetching the line number.
            // See fish-shell issue 4161.
            streams
                .out
                .appendln(&parser.lineno_for_display().to_wstring());
        }
        Subcommand::Is(question) => return answered(question.holds(parser)),
        Subcommand::StackTrace => {
            streams.out.append(&parser.stack_trace());
        }
        Subcommand::CurrentCommand => {
            let command = &parser.libdata().status_vars.command;
            if command.is_empty() {
                streams.out.appendln(get_program_name());
            } else {
                streams.out.appendln(command);
            }
        }
        Subcommand::CurrentCommandline => {
            streams
                .out
                .appendln(&parser.libdata().status_vars.commandline);
        }
        Subcommand::FishPath => {
            streams.out.appendln(&fish_path_text(get_fish_path()));
        }
        Subcommand::Terminal => {
            streams.out.appendln(xtversion().unwrap_or_default());
        }
        Subcommand::TerminalOs => {
            let Some(line) = terminal_os_line(TERMINAL_OS_NAME.get()) else {
                return Err(STATUS_CMD_ERROR);
            };
            streams.out.appendln(line);
        }
    }
    Ok(SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::{Question, Subcommand, UnknownSubcommand};
    use crate::builtins::tests::ran;
    use crate::common::PROGRAM_NAME;
    use crate::prelude::L;

    /// The program's name, as `main` sets it before anything runs: the
    /// subcommands that say the Shell's own name read it.
    fn named() {
        let _ = PROGRAM_NAME.set(L!("aosh"));
    }

    mod summary {
        use super::super::login_line;
        use crate::builtins::tests::ran;

        /// Verifies: REQ-SHELL-117. Technique: partition. Oracle: specification.
        #[test]
        fn the_summary_says_whether_this_is_a_login_shell() {
            assert_eq!(login_line(true).to_string(), "This is a login shell");
            assert_eq!(login_line(false).to_string(), "This is not a login shell");
        }

        /// Verifies: REQ-SHELL-117. Technique: partition. Oracle: specification.
        #[test]
        fn status_alone_says_the_login_the_job_control_and_the_stack() {
            let outcome = ran("status");
            assert_eq!(outcome.status, 0);
            let mut lines = outcome.output.lines();
            assert_eq!(lines.next(), Some("This is not a login shell"));
            let job_control = lines.next().expect("the job control line");
            assert!(
                [
                    "Job control: Only on interactive jobs",
                    "Job control: Never",
                    "Job control: Always"
                ]
                .contains(&job_control),
                "{job_control}"
            );
        }
    }

    mod questions {
        use crate::builtins::tests::{Shell, ran};
        use crate::parser::Block;
        use crate::proc::set_interactive_session;

        /// Verifies: REQ-SHELL-119. Technique: decision-table. Oracle: specification.
        #[test]
        fn the_questions_hold_where_the_shell_is_so_and_not_elsewhere() {
            let outcome = ran(
                "status -b; echo $status; begin; status is-block; echo $status; end; \
                 status -c; echo $status; echo (status is-command-substitution; echo $status); \
                 status -l; echo $status; status is-login; echo $status; \
                 status -i; echo $status; status is-interactive; echo $status; \
                 status is-breakpoint; echo $status; \
                 status --is-interactive-read; echo $status",
            );
            assert_eq!(outcome.output, "1\n0\n1\n0\n1\n1\n1\n1\n1\n1\n");
        }

        /// Verifies: REQ-SHELL-119. Technique: decision-table. Oracle: specification.
        #[test]
        fn the_questions_hold_in_an_interactive_shell_and_at_a_breakpoint() {
            let mut shell = Shell::new();
            set_interactive_session(true);
            let held = shell.parser().push_block(Block::breakpoint_block());
            let outcome = shell.ran(
                "status -i; echo $status; status is-interactive; echo $status; \
                 status is-breakpoint; echo $status",
            );
            shell.parser().pop_block(held);
            set_interactive_session(false);
            assert_eq!(outcome.output, "0\n0\n0\n");
        }

        /// Verifies: REQ-SHELL-123. Technique: state-transition. Oracle: specification.
        #[test]
        fn the_job_control_mode_is_set_and_answered_in_each_of_its_three_states() {
            let mut shell = Shell::new();
            let before = crate::proc::get_job_control_mode();
            let outcome = shell.ran(
                "for mode in none interactive full; status job-control $mode; \
                 status is-no-job-control; echo -n $status; \
                 status --is-interactive-job-control; echo -n $status; \
                 status --is-full-job-control; echo $status; status | string match 'Job control:*'; end; \
                 status --job-control=none; status --is-no-job-control; echo $status; \
                 status -j interactive; status is-interactive-job-control; echo $status",
            );
            crate::proc::set_job_control_mode(before);
            assert_eq!(
                outcome.output,
                "011\nJob control: Never\n101\nJob control: Only on interactive jobs\n110\n\
                 Job control: Always\n0\n0\n"
            );
        }

        /// Verifies: REQ-SHELL-130. Technique: partition. Oracle: specification.
        #[test]
        fn an_invalid_job_control_mode_is_refused_in_both_forms() {
            let outcome = ran(
                "status job-control full1; echo $status; status --job-control=1none; echo $status; \
                 status job-control abc cdf; echo $status; status job-control; echo $status",
            );
            assert_eq!(outcome.output, "1\n1\n2\n2\n");
            assert_eq!(
                outcome.errors,
                "status job-control: Invalid job control mode 'full1'\n\
                 status: Invalid job control mode '1none'\n\
                 status job-control: expected 1 arguments; got 2\n\
                 status job-control: expected 1 arguments; got 0\n"
            );
        }
    }

    mod current {
        use std::io::Write as _;

        use super::named;
        use crate::builtins::tests::{Shell, ran};
        use crate::prelude::WString;

        /// Verifies: REQ-SHELL-121. Technique: partition. Oracle: specification.
        #[test]
        fn the_running_function_is_named_and_outside_one_not_a_function() {
            let outcome = ran(
                "status current-function; function g2_outer; g2_inner; end; \
                 function g2_inner; status function; status -L 1 current-function; status -L 0 function; end; \
                 g2_outer; eval g2_inner; functions -e g2_outer g2_inner",
            );
            assert_eq!(
                outcome.output,
                "Not a function\ng2_inner\ng2_inner\nNot a function\ng2_inner\ng2_inner\nNot a function\n"
            );
        }

        /// Verifies: REQ-SHELL-121. Technique: partition. Oracle: specification.
        #[test]
        fn the_running_file_is_named_whole_by_basename_and_by_dirname() {
            let outcome = ran("status filename; status -f; status basename; status dirname");
            assert_eq!(outcome.output, "Standard input\n".repeat(4));
            let mut file = atomos_aosh_tempfile::new_file().expect("a file of the test's own");
            file.get_mut()
                .write_all(b"status current-filename; status basename; status dirname\n")
                .expect("the script written");
            let path = file.path();
            let outcome = ran(&format!("source {}", path.display()));
            let directory = path.parent().expect("the file's directory");
            let name = path.file_name().expect("the file's name");
            assert_eq!(
                outcome.output,
                format!(
                    "{}\n{}\n{}\n",
                    path.display(),
                    name.to_string_lossy(),
                    directory.display()
                )
            );
            let outcome = ran("echo 'status filename' | source");
            assert_eq!(outcome.output, "-\n");
        }

        /// Verifies: REQ-SHELL-121. Technique: partition. Oracle: specification.
        #[test]
        fn the_line_number_is_the_running_line_s() {
            let outcome = ran("status line-number\necho\nstatus -n; status --current-line-number");
            assert_eq!(outcome.output, "1\n\n3\n3\n");
        }

        /// Verifies: REQ-SHELL-121. Technique: partition. Oracle: specification.
        #[test]
        fn the_stack_trace_names_each_function_called() {
            let outcome = ran("function g2_trace_main; status stack-trace; end; \
                 function g2_trace_other; g2_trace_main; end; g2_trace_other; \
                 functions -e g2_trace_main g2_trace_other");
            let lines: Vec<&str> = outcome.output.lines().collect();
            assert_eq!(lines[0], "in function 'g2_trace_main'");
            assert!(
                lines.contains(&"in function 'g2_trace_other'"),
                "{}",
                outcome.output
            );
            let outcome = ran("function g2_trace; status -t; end; g2_trace; functions -e g2_trace");
            assert!(
                outcome.output.starts_with("in function 'g2_trace'\n"),
                "{}",
                outcome.output
            );
        }

        /// Verifies: REQ-SHELL-121. Technique: partition. Oracle: specification.
        #[test]
        fn the_current_command_and_commandline_are_said() {
            named();
            let mut shell = Shell::new();
            let outcome = shell.ran("status current-command; status current-commandline");
            assert_eq!(outcome.output, "aosh\n\n");
            let status_vars = &mut shell.parser().libdata_mut().status_vars;
            status_vars.command = WString::from_str("g2_command");
            status_vars.commandline = WString::from_str("g2_command one; two");
            let outcome = shell.ran("status current-command; status current-commandline");
            assert_eq!(outcome.output, "g2_command\ng2_command one; two\n");
        }
    }

    mod flags {
        use crate::builtins::tests::ran;

        /// Verifies: REQ-SHELL-124. Technique: partition. Oracle: specification.
        #[test]
        fn each_listed_feature_is_known_to_test_feature_in_the_state_listed() {
            let outcome = ran("status features");
            assert_eq!(outcome.status, 0);
            assert!(outcome.output.lines().count() > 1, "{}", outcome.output);
            for line in outcome.output.lines() {
                let mut words = line.split_whitespace();
                let name = words.next().expect("the feature's name");
                let state = words.next().expect("the feature's state");
                let tested = ran(&format!("status test-feature {name}; echo $status"));
                assert!(["on", "off"].contains(&state), "{line}");
                let expected = if state == "on" { "0\n" } else { "1\n" };
                assert_eq!(tested.output, expected, "{line}");
            }
        }

        /// Verifies: REQ-SHELL-341. Technique: partition. Oracle: specification.
        #[test]
        fn a_feature_is_tested_on_off_and_unknown() {
            let outcome = ran("status test-feature stderr-nocaret; echo $status; \
                 status test-feature not-a-feature; echo $status");
            assert_eq!(outcome.output, "0\n2\n");
            let outcome = ran("status test-feature remove-percent-self; echo $status");
            assert_eq!(outcome.output, "1\n");
        }

        /// Verifies: REQ-SHELL-130. Technique: boundary. Oracle: specification.
        #[test]
        fn a_feature_test_takes_exactly_one_argument() {
            let outcome =
                ran("status test-feature; echo $status; status test-feature one two; echo $status");
            assert_eq!(outcome.output, "2\n2\n");
            assert_eq!(
                outcome.errors,
                "status test-feature: expected 1 arguments; got 0\n\
                 status test-feature: expected 1 arguments; got 2\n"
            );
        }
    }

    mod files {
        use std::collections::BTreeSet;
        use std::fs::Permissions;
        use std::os::unix::fs::PermissionsExt as _;
        use std::path::Path;

        use super::super::{data_file, files_below, listed};
        use crate::builtins::tests::{Shell, ran};
        use crate::env::config_paths::language_data;
        use crate::prelude::{L, WString};

        /// Every file below `directory`, by a walk of the test's own: the
        /// top level's vendor directories left out.
        fn walked(directory: &Path, relative: &Path, found: &mut BTreeSet<String>) {
            for entry in std::fs::read_dir(directory.join(relative)).expect("a readable directory")
            {
                let entry = entry.expect("a directory entry");
                let name = relative.join(entry.file_name());
                if relative.as_os_str().is_empty()
                    && entry.file_name().to_string_lossy().starts_with("vendor_")
                {
                    continue;
                }
                if entry.path().is_dir() {
                    walked(directory, &name, found);
                } else {
                    found.insert(name.to_string_lossy().into_owned());
                }
            }
        }

        /// Verifies: REQ-SHELL-126. Technique: property. Oracle: invariant.
        #[test]
        fn list_files_lists_exactly_what_get_file_serves() {
            let data = language_data().expect("the language's data directory");
            let mut expected = BTreeSet::new();
            walked(data, Path::new(""), &mut expected);
            let mut shell = Shell::new();
            let outcome = shell.ran("status list-files");
            assert_eq!(outcome.status, 0);
            let listed: Vec<&str> = outcome.output.lines().collect();
            let once: BTreeSet<String> = listed.iter().map(|path| (*path).to_owned()).collect();
            assert_eq!(once.len(), listed.len(), "a file listed twice");
            assert_eq!(once, expected);
            assert!(listed.iter().all(|path| !path.starts_with("vendor_")));
            for path in listed {
                let outcome = shell.ran(&format!("status get-file '{path}'"));
                let contents = std::fs::read(data.join(path)).expect("the file's contents");
                assert_eq!(outcome.status, 0, "{path}");
                assert_eq!(outcome.output.as_bytes(), contents.as_slice(), "{path}");
            }
        }

        /// Verifies: REQ-SHELL-126. Technique: partition. Oracle: specification.
        #[test]
        fn list_files_shows_the_files_under_each_prefix_and_fails_on_none() {
            let outcome = ran("status list-files functions/fish_prompt.fish completions/aosh.fish");
            assert_eq!(
                (outcome.output.as_str(), outcome.status),
                ("completions/aosh.fish\nfunctions/fish_prompt.fish\n", 0)
            );
            let outcome =
                ran("status list-files completions/aosh.fish completions/aosh; echo $status");
            assert_eq!(
                outcome.output,
                "completions/aosh.fish\ncompletions/aosh.fish\n0\n"
            );
            let outcome = ran("status list-files g2-no-such-prefix; echo $status");
            assert_eq!(outcome.output, "1\n");
            let outcome = ran("status list-files functions/\\xff; echo $status");
            assert_eq!(outcome.output, "1\n");
        }

        /// Verifies: REQ-SHELL-126. Technique: partition. Oracle: specification.
        #[test]
        fn the_walk_takes_each_directory_once_follows_links_and_leaves_vendor_out() {
            let directory = atomos_aosh_tempfile::new_dir().expect("a directory of the test's own");
            let root = directory.path();
            std::fs::create_dir_all(root.join("functions/nested")).expect("the tree");
            std::fs::create_dir(root.join("vendor_functions.d")).expect("a vendor directory");
            std::fs::write(root.join("vendor_functions.d/theirs.fish"), "").expect("a vendor file");
            std::fs::write(root.join("functions/nested/vendor_kept.fish"), "").expect("a file");
            std::fs::write(root.join("functions/one.fish"), "").expect("a file");
            let mut by_the_test = BTreeSet::new();
            walked(root, Path::new(""), &mut by_the_test);
            assert_eq!(
                by_the_test,
                BTreeSet::from(
                    ["functions/nested/vendor_kept.fish", "functions/one.fish"].map(String::from)
                )
            );
            let closed = root.join("functions/closed");
            std::fs::create_dir(&closed).expect("a directory to close");
            std::fs::set_permissions(&closed, Permissions::from_mode(0o000))
                .expect("the directory closed");
            std::os::unix::fs::symlink("..", root.join("functions/nested/up")).expect("a loop");
            std::os::unix::fs::symlink("one.fish", root.join("functions/linked.fish"))
                .expect("a linked file");
            std::os::unix::fs::symlink("missing", root.join("functions/dangling.fish"))
                .expect("a dangling link");
            let mut found: Vec<String> =
                files_below(root).iter().map(ToString::to_string).collect();
            found.sort();
            assert_eq!(
                found,
                [
                    "functions/linked.fish",
                    "functions/nested/vendor_kept.fish",
                    "functions/one.fish"
                ]
            );
            assert_eq!(files_below(&root.join("g2-missing")), Vec::<WString>::new());
            std::fs::set_permissions(&closed, Permissions::from_mode(0o755))
                .expect("the directory opened again");
        }

        /// Verifies: REQ-SHELL-128. Technique: partition. Oracle: specification; a name
        /// that is not UTF-8 is served nothing, where fish panicked.
        #[test]
        fn get_file_serves_nothing_outside_the_data_directory_or_in_vendor_ones() {
            let data = Path::new("/usr/share/aosh");
            let files = [L!("functions/x.fish").to_owned()];
            for refused in [
                "../etc/passwd",
                "/etc/passwd",
                "functions/../../x",
                "./functions/x.fish",
                "vendor_functions.d/x.fish",
                "",
            ] {
                assert_eq!(
                    data_file(data, &files, &WString::from_str(refused)),
                    None,
                    "{refused}"
                );
            }
            assert_eq!(
                data_file(data, &files, L!("functions/x.fish")),
                Some(data.join("functions/x.fish"))
            );
            let outcome = ran(
                "status get-file ../COPYING; echo $status; status get-file functions/\\xff; echo $status; \
                 status get-file g2-missing; echo $status",
            );
            assert_eq!(
                (outcome.output.as_str(), outcome.errors.as_str()),
                ("1\n1\n1\n", "")
            );
        }

        /// Verifies: REQ-SHELL-126, REQ-SHELL-128. Technique: partition. Oracle: invariant.
        #[test]
        fn get_file_serves_no_path_list_files_does_not_list_a_link_back_up_included() {
            let directory = atomos_aosh_tempfile::new_dir().expect("a directory of the test's own");
            let root = directory.path();
            std::fs::create_dir_all(root.join("functions/nested")).expect("the tree");
            std::fs::write(root.join("functions/one.fish"), "").expect("a file");
            std::os::unix::fs::symlink("..", root.join("functions/nested/up")).expect("a loop");
            let files = files_below(root);
            let through_the_link = L!("functions/nested/up/one.fish");
            assert!(root.join("functions/nested/up/one.fish").is_file());
            assert_eq!(files, [L!("functions/one.fish").to_owned()]);
            assert_eq!(data_file(root, &files, through_the_link), None);
            assert_eq!(
                data_file(root, &files, L!("functions/one.fish")),
                Some(root.join("functions/one.fish"))
            );
        }

        /// Verifies: REQ-SHELL-130. Technique: boundary. Oracle: specification.
        #[test]
        fn get_file_takes_exactly_one_argument() {
            let outcome =
                ran("status get-file; echo $status; status get-file one two; echo $status");
            assert_eq!(outcome.output, "2\n2\n");
            assert_eq!(
                outcome.errors,
                "status get-file: expected 1 arguments; got 0\nstatus get-file: expected 1 arguments; got 2\n"
            );
        }

        /// Verifies: REQ-SHELL-126. Technique: partition. Oracle: specification.
        #[test]
        fn listed_files_are_sorted_as_file_names_once_for_each_prefix_they_start_with() {
            let files = [
                WString::from_str("functions/b10.fish"),
                WString::from_str("functions/b9.fish"),
                WString::from_str("completions/a.fish"),
            ];
            assert_eq!(
                listed(&files, &[]),
                [
                    WString::from_str("completions/a.fish"),
                    WString::from_str("functions/b9.fish"),
                    WString::from_str("functions/b10.fish")
                ]
            );
            assert_eq!(
                listed(&files, &[L!("comp")]),
                [WString::from_str("completions/a.fish")]
            );
            assert_eq!(
                listed(&files, &[L!("functions/b9"), L!("functions/")]),
                [
                    WString::from_str("functions/b9.fish"),
                    WString::from_str("functions/b9.fish"),
                    WString::from_str("functions/b10.fish")
                ]
            );
        }
    }

    mod terminal {
        use std::path::PathBuf;

        use super::super::{build_info_text, fish_path_text, terminal_os_line};
        use super::named;
        use crate::builtins::tests::{Shell, ran};
        use crate::env::config_paths::FishPath;
        use crate::prelude::{L, WString};
        use crate::tty_handoff::TERMINAL_OS_NAME;

        /// Verifies: REQ-SHELL-132. Technique: partition. Oracle: specification.
        #[test]
        fn build_info_says_the_build_system_version_target_profile_and_features() {
            for (version, target, host, profile, features) in [
                ("4.10.0", "g2-arch", "g2-arch", "release", &[][..]),
                (
                    "1",
                    "g2-target",
                    "g2-host",
                    "debug",
                    &["crt-static", "g2-feature"][..],
                ),
            ] {
                let text = build_info_text(version, target, host, profile, features).to_string();
                for said in [version, target, host, profile].iter().chain(features) {
                    assert!(text.contains(said), "{said} in {text}");
                }
                assert!(text.contains("Build system: "), "{text}");
            }
            let outcome = ran("status build-info; status buildinfo");
            assert_eq!(outcome.status, 0);
            assert!(
                outcome.output.starts_with("Build system: Cargo\nVersion: "),
                "{}",
                outcome.output
            );
        }

        /// Verifies: REQ-SHELL-132. Technique: partition. Oracle: specification.
        #[test]
        fn fish_path_is_the_shell_s_resolved_path_or_its_name() {
            named();
            let running = std::env::current_exe().expect("the test's own program");
            let resolved = running.canonicalize().expect("its resolved path");
            assert_eq!(
                fish_path_text(&FishPath::Absolute(running)).to_string(),
                resolved.display().to_string()
            );
            assert_eq!(
                fish_path_text(&FishPath::Absolute(PathBuf::from("/g2/missing/aosh"))).to_string(),
                "/g2/missing/aosh"
            );
            assert_eq!(fish_path_text(&FishPath::LookUpInPath).to_string(), "aosh");
            let outcome = ran("status fish-path; status --fish-path");
            assert_eq!(outcome.status, 0);
            assert_eq!(outcome.output.lines().count(), 2);
        }

        /// Verifies: REQ-SHELL-132. Technique: partition. Oracle: specification.
        #[test]
        fn the_terminal_s_name_is_said_and_its_features_tested() {
            assert_eq!(terminal_os_line(None), None);
            assert_eq!(terminal_os_line(Some(&None)), None);
            let name = Some(WString::from_str("Linux\nsecond line"));
            assert_eq!(terminal_os_line(Some(&name)), Some(L!("Linux")));
            let name = Some(WString::from_str("Linux"));
            assert_eq!(terminal_os_line(Some(&name)), Some(L!("Linux")));
            let outcome = ran("status terminal; echo $status; \
                 status test-terminal-feature scroll-content-up; echo $status");
            assert_eq!(outcome.output, "\n0\n1\n");
        }

        /// Verifies: REQ-SHELL-132. Technique: partition. Oracle: specification.
        #[test]
        fn the_terminal_s_system_is_said_once_the_terminal_has_named_it() {
            // As documented: the system's name and status 0, or status 1 where
            // the terminal has named none.
            let said = |name: Option<&Option<WString>>| {
                name.and_then(Option::as_ref)
                    .map_or_else(|| "1\n".to_owned(), |name| format!("{name}\n0\n"))
            };
            assert_eq!(said(None), "1\n");
            let mut shell = Shell::new();
            let outcome = shell.ran("status terminal-os; echo $status");
            assert_eq!(outcome.output, said(TERMINAL_OS_NAME.get()));
            let _ = TERMINAL_OS_NAME.get_or_init(|| Some(WString::from_str("G2 system")));
            let outcome = shell.ran("status terminal-os; echo $status");
            assert_eq!(outcome.output, said(TERMINAL_OS_NAME.get()));
            assert_eq!(
                said(Some(&Some(WString::from_str("G2 system")))),
                "G2 system\n0\n"
            );
        }

        /// Verifies: REQ-SHELL-130. Technique: partition. Oracle: specification.
        #[test]
        fn a_terminal_feature_test_takes_one_known_feature() {
            let outcome = ran(
                "status test-terminal-feature; status test-terminal-feature 1 2; \
                 status test-terminal-feature unrecognized-feature; echo $status",
            );
            assert_eq!(outcome.output, "2\n");
            assert_eq!(
                outcome.errors,
                "status test-terminal-feature: expected 1 arguments; got 0\n\
                 status test-terminal-feature: expected 1 arguments; got 2\n\
                 status test-terminal-feature: unrecognized feature 'unrecognized-feature'\n"
            );
        }
    }

    /// Verifies: REQ-SHELL-130. Technique: partition. Oracle: specification: the
    /// words and aliases of `doc_src/cmds/status.rst`.
    #[test]
    fn each_documented_word_names_its_subcommand_and_the_first_is_the_one_said() {
        use Question as Q;
        use Subcommand as S;
        let documented = [
            (
                S::Is(Q::CommandSubstitution),
                &["is-command-substitution"][..],
            ),
            (S::Is(Q::Block), &["is-block"][..]),
            (S::Is(Q::Breakpoint), &["is-breakpoint"][..]),
            (S::Is(Q::Interactive), &["is-interactive"][..]),
            (S::Is(Q::InteractiveRead), &["is-interactive-read"][..]),
            (S::Is(Q::Login), &["is-login"][..]),
            (S::Is(Q::FullJobControl), &["is-full-job-control"][..]),
            (
                S::Is(Q::InteractiveJobControl),
                &["is-interactive-job-control"][..],
            ),
            (S::Is(Q::NoJobControl), &["is-no-job-control"][..]),
            (S::CurrentCommand, &["current-command"][..]),
            (S::CurrentCommandline, &["current-commandline"][..]),
            (S::Filename, &["filename", "current-filename"][..]),
            (S::Basename, &["basename"][..]),
            (S::Dirname, &["dirname"][..]),
            (S::FishPath, &["fish-path"][..]),
            (S::Function, &["function", "current-function"][..]),
            (S::LineNumber, &["line-number", "current-line-number"][..]),
            (S::StackTrace, &["stack-trace", "print-stack-trace"][..]),
            (S::JobControl, &["job-control"][..]),
            (S::Features, &["features"][..]),
            (S::TestFeature, &["test-feature"][..]),
            (S::BuildInfo, &["build-info"][..]),
            (S::GetFile, &["get-file"][..]),
            (S::ListFiles, &["list-files"][..]),
            (S::Terminal, &["terminal"][..]),
            (S::TerminalOs, &["terminal-os"][..]),
            (S::TestTerminalFeature, &["test-terminal-feature"][..]),
        ];
        for (subcommand, words) in documented {
            assert_eq!(subcommand.word().to_string(), words[0]);
            for word in words {
                assert_eq!(word.parse::<Subcommand>(), Ok(subcommand), "{word}");
            }
        }
        let unknown = "g2-unknown".parse::<Subcommand>();
        assert_eq!(unknown, Err(UnknownSubcommand("g2-unknown".to_owned())));
        assert_eq!(
            unknown.map_err(|refusal| refusal.to_string()),
            Err("'g2-unknown' names no subcommand of status".to_owned())
        );
    }

    /// Verifies: REQ-SHELL-130. Technique: partition. Oracle: specification, section 6
    /// (a message names the argument at fault): the word after the options, where
    /// fish named the first argument.
    #[test]
    fn status_refuses_what_it_does_not_know_and_what_cannot_go_together() {
        let outcome = ran(
            "status --is-interactive --is-login; echo $status; status -b is-interactive; echo $status; \
             status unknown-subcmd; echo $status; status -L abc; echo $status; \
             status -L 9999999999999999999999; echo $status; status -L -1; echo $status; \
             status -x; echo $status; status --help=x; echo $status; status -L; echo $status; \
             status is-block extra; echo $status; status -b -j full; echo $status",
        );
        assert_eq!(outcome.output, "1\n1\n2\n2\n2\n2\n2\n2\n2\n2\n1\n");
        let lines: Vec<&str> = outcome.errors.lines().collect();
        assert_eq!(
            lines,
            [
                "status: is-interactive is-login: options cannot be used together",
                "status: is-block is-interactive: options cannot be used together",
                "status unknown-subcmd: invalid subcommand",
                "status: abc: invalid integer",
                "status: Invalid level value '9999999999999999999999'",
                "status: Invalid level value '-1'",
                "status: -x: unknown option",
                "status: --help=x: option does not take an argument",
                "status: -L: option requires an argument",
                "status is-block: expected 0 arguments; got 1",
                "status: is-block job-control: options cannot be used together",
            ]
        );
        let outcome = ran("status -L 1 g2-unknown; echo $status");
        assert_eq!(
            (outcome.output.as_str(), outcome.errors.as_str()),
            ("2\n", "status g2-unknown: invalid subcommand\n")
        );
    }

    /// Verifies: REQ-SHELL-343. Technique: partition. Oracle: specification.
    #[test]
    fn status_help_asks_the_help_printer_for_status() {
        let outcome = ran(
            "function __fish_print_help; echo help for $argv; end; status --help; \
             set -l answered $status; functions -e __fish_print_help; echo $answered",
        );
        assert_eq!(outcome.output, "help for status\n0\n");
    }
}
