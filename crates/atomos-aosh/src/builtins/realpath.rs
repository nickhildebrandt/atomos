// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/realpath.rs`; its panic cut, its
//! refusals with every cause, its items documented and tests added.
//!
//! The `realpath` builtin: prints each path absolute, its links resolved,
//! or with `-s` only made absolute and normalised, for systems without a
//! `realpath` command (`doc_src/cmds/realpath.rst`).

use super::prelude::*;
use crate::env::Environment as _;
use crate::error_format;
use crate::{
    path::path_apply_working_directory,
    wutil::{normalise_path, wrealpath},
};

/// What `realpath`'s options ask.
#[derive(Default)]
struct Options {
    print_help: bool,
    no_symlinks: bool,
}

const SHORT_OPTIONS: &wstr = L!("+hs");
const LONG_OPTIONS: &[WOption] = &[
    wopt(L!("no-symlinks"), NoArgument, 's'),
    wopt(L!("help"), NoArgument, 'h'),
];

/// Reads `realpath`'s options, and gives back what they ask and the index
/// of the first path.
fn parse_options(
    args: &mut [&wstr],
    parser: &Parser,
    streams: &mut IoStreams,
) -> Result<(Options, usize), ErrorCode> {
    let cmd = args[0];

    let mut opts = Options::default();

    let mut w = WGetopter::new(SHORT_OPTIONS, LONG_OPTIONS, args);

    while let Some(c) = w.next_opt() {
        match c {
            's' => opts.no_symlinks = true,
            'h' => opts.print_help = true,
            ';' => {
                builtin_unexpected_argument(parser, streams, cmd, args[w.wopt_index - 1], false);
                return Err(STATUS_INVALID_ARGS);
            }
            // '?', an unknown option: the only other answer WGetopter gives.
            _ => {
                builtin_unknown_option(parser, streams, cmd, args[w.wopt_index - 1], false);
                return Err(STATUS_INVALID_ARGS);
            }
        }
    }

    Ok((opts, w.wopt_index))
}

/// `arg` made absolute against the working directory with its links
/// resolved, and normalised: slashes squashed, `.` and `..` taken away.
fn absolute_unresolved(parser: &Parser, arg: &wstr) -> Result<WString, std::io::Error> {
    let real_pwd = wrealpath(&parser.vars().get_pwd_slash())?;
    let absolute_arg = if arg.starts_with(L!("/")) {
        arg.to_owned()
    } else {
        path_apply_working_directory(arg, &real_pwd)
    };
    Ok(normalise_path(&absolute_arg, false))
}

/// An error made text whole: its message, then each cause under it, each
/// after a colon -- the form atomos's `said` gives an error (§5d rule 39),
/// written here since the Shell links no crate of atomos (D-20261223-0532).
fn said(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(under) = cause {
        text.push_str(": ");
        text.push_str(&under.to_string());
        cause = under.source();
    }
    text
}

/// Runs `realpath`: prints each path absolute, its links resolved, or
/// with `-s` without resolving them. In general scripts shouldn't invoke
/// this directly: `realpath` falls back to it where no command of that
/// name is found.
///
/// # Errors
///
/// 2 for an option it refuses or no path; 1 where a path cannot be
/// resolved, after printing the others.
pub fn realpath(parser: &mut Parser, streams: &mut IoStreams, args: &mut [&wstr]) -> BuiltinResult {
    let cmd = args[0];
    let (opts, optind) = parse_options(args, parser, streams)?;

    if opts.print_help {
        builtin_print_help(parser, streams, cmd);
        return Ok(SUCCESS);
    }

    if optind == args.len() {
        builtin_print_help(parser, streams, cmd);
        return Err(STATUS_INVALID_ARGS);
    }

    let mut had_error = false;

    for &arg in &args[optind..] {
        let resolved = if opts.no_symlinks {
            absolute_unresolved(parser, arg)
                .map_err(|error| error_format!("%s failed: %s", "realpath", said(&error)))
        } else {
            wrealpath(arg).map_err(|error| error_format!("%s: %s", arg, said(&error)))
        };
        match resolved {
            Ok(path) => {
                streams.out.appendln(&path);
            }
            Err(refusal) => {
                refusal.cmd(cmd).finish(streams);
                had_error = true;
            }
        }
    }

    if had_error {
        Err(STATUS_CMD_ERROR)
    } else {
        Ok(SUCCESS)
    }
}

#[cfg(test)]
mod tests {
    use std::fmt;

    use super::said;
    use crate::builtins::tests::{Shell, linked_directory, ran, ran_elsewhere};

    /// Verifies: REQ-SHELL-161. Technique: partition. Oracle: specification.
    #[test]
    fn each_path_is_printed_absolute_with_its_links_resolved() {
        let base = linked_directory("realpath");
        let base = base.display();
        let ran = ran_elsewhere(&format!(
            "cd {base}; builtin realpath linked linked/ {base}//linked/../linked linked/new"
        ));
        assert_eq!(ran.status, 0, "{}", ran.errors);
        assert_eq!(
            ran.output,
            format!("{base}/real\n{base}/real\n{base}/real\n{base}/real/new\n")
        );
    }

    /// Verifies: REQ-SHELL-161. Technique: partition. Oracle: specification.
    #[test]
    fn no_symlinks_only_makes_paths_absolute_and_squashes_them() {
        let base = linked_directory("realpath-s");
        let base = base.display();
        let ran = ran_elsewhere(&format!(
            "cd {base}; builtin realpath -s linked linked// ./a/../linked //x//y/ /; \
             builtin realpath --no-symlinks linked"
        ));
        assert_eq!(ran.status, 0, "{}", ran.errors);
        assert_eq!(
            ran.output,
            format!("{base}/linked\n{base}/linked\n{base}/linked\n/x/y\n/\n{base}/linked\n")
        );
    }

    /// Verifies: REQ-SHELL-356. Technique: partition. Oracle: specification.
    #[test]
    fn a_path_that_cannot_be_resolved_fails_after_the_others_are_printed() {
        let ran = ran("builtin realpath /nonexistent-g1/a/b /; echo $status");
        assert_eq!(ran.output, "/\n1\n");
        assert!(ran.errors.contains("/nonexistent-g1/a/b"), "{}", ran.errors);
    }

    /// Verifies: REQ-SHELL-356. Technique: fault-injection. Oracle: specification.
    #[test]
    fn without_a_working_directory_no_path_is_made_absolute() {
        let base = linked_directory("realpath-gone");
        let mut shell = Shell::new();
        let back = std::env::current_dir().expect("the working directory");
        let ran = shell.ran(&format!("cd {}/real", base.display()));
        assert_eq!(ran.status, 0, "{}", ran.errors);
        std::fs::remove_dir_all(&base).expect("the directory removed");
        let ran = shell.ran("builtin realpath -s a; echo $status");
        std::env::set_current_dir(back).expect("the working directory back");
        assert_eq!(ran.output, "1\n");
        assert!(ran.errors.contains("realpath failed"), "{}", ran.errors);
    }

    /// Verifies: REQ-SHELL-163, REQ-SHELL-364, REQ-SHELL-476.
    /// Technique: partition. Oracle: specification.
    /// The help shown, without a path and for `-h`, is the builtin's page,
    /// compiled in from `doc_src`.
    #[test]
    fn no_path_shows_the_help_and_fails_with_status_2() {
        let ran = ran("builtin realpath; echo $status; builtin realpath -h; echo $status");
        let page = crate::builtins::page("realpath").text;
        assert_eq!(ran.output, format!("{page}2\n{page}0\n"));
    }

    /// Verifies: REQ-SHELL-357. Technique: partition. Oracle: specification.
    #[test]
    fn unknown_options_and_arguments_to_options_are_refused() {
        for script in [
            "builtin realpath -x /",
            "builtin realpath --no-symlinks=1 /",
        ] {
            let ran = ran(script);
            assert_eq!((ran.output.as_str(), ran.status), ("", 2), "{script}");
            assert!(!ran.errors.is_empty(), "{script}");
        }
    }

    /// An error with one cause under it, as a path's resolution may give.
    #[derive(Debug)]
    struct Wrapped(std::io::Error);

    impl fmt::Display for Wrapped {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("the working directory could not be resolved")
        }
    }

    impl std::error::Error for Wrapped {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.0)
        }
    }

    /// Verifies: REQ-SHELL-356. Technique: partition. Oracle: specification.
    #[test]
    fn a_refusal_says_the_error_and_every_cause_under_it() {
        let alone = std::io::Error::from_raw_os_error(libc::ENOENT);
        assert_eq!(said(&alone), "No such file or directory (os error 2)");
        let wrapped = Wrapped(std::io::Error::from_raw_os_error(libc::ENOENT));
        assert_eq!(
            said(&wrapped),
            "the working directory could not be resolved: No such file or directory (os error 2)"
        );
    }
}
