// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/pwd.rs`; its panic on an unexpected
//! option answer cut, its items documented and tests added.
//!
//! The `pwd` builtin: prints the working directory, logical as `$PWD`
//! says it or physical with its links resolved (`doc_src/cmds/pwd.rst`).

use super::prelude::*;
use crate::{builtins::Error, env::Environment as _, error_format, wutil::wrealpath};

const SHORT_OPTIONS: &wstr = L!("LPh");
const LONG_OPTIONS: &[WOption] = &[
    wopt(L!("help"), NoArgument, 'h'),
    wopt(L!("logical"), NoArgument, 'L'),
    wopt(L!("physical"), NoArgument, 'P'),
];

/// Runs `pwd`: prints `$PWD`, or with `-P` that directory with its links
/// resolved; `-L`, the default, does not resolve them.
///
/// # Errors
///
/// 2 for an option or an argument it refuses; 1 where the directory
/// cannot be resolved or no working directory is known.
pub fn pwd(parser: &mut Parser, streams: &mut IoStreams, argv: &mut [&wstr]) -> BuiltinResult {
    let cmd = argv[0];
    let count = argv.len();
    let mut resolve_symlinks = false;
    let mut w = WGetopter::new(SHORT_OPTIONS, LONG_OPTIONS, argv);
    while let Some(opt) = w.next_opt() {
        match opt {
            'L' => resolve_symlinks = false,
            'P' => resolve_symlinks = true,
            'h' => {
                builtin_print_help(parser, streams, cmd);
                return Ok(SUCCESS);
            }
            ';' => {
                builtin_unexpected_argument(parser, streams, cmd, argv[w.wopt_index - 1], false);
                return Err(STATUS_INVALID_ARGS);
            }
            // '?', an unknown option: the only other answer WGetopter gives.
            _ => {
                builtin_unknown_option(parser, streams, cmd, argv[w.wopt_index - 1], false);
                return Err(STATUS_INVALID_ARGS);
            }
        }
    }

    if w.wopt_index != count {
        error_format!(Error::UNEXP_ARG_COUNT, 0, count - 1)
            .cmd(cmd)
            .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    }

    let mut pwd = parser
        .vars()
        .get(L!("PWD"))
        .map_or_else(WString::new, |var| var.as_string());
    if resolve_symlinks {
        match wrealpath(&pwd) {
            Ok(real_pwd) => pwd = real_pwd,
            Err(error) => {
                error_format!("%s failed: %s", "realpath", error.to_string())
                    .cmd(cmd)
                    .finish(streams);
                return Err(STATUS_CMD_ERROR);
            }
        }
    }
    if pwd.is_empty() {
        return Err(STATUS_CMD_ERROR);
    }
    streams.out.appendln(&pwd);
    Ok(SUCCESS)
}

#[cfg(test)]
mod tests {
    use crate::builtins::tests::{Shell, linked_directory, ran, ran_elsewhere};

    /// Verifies: REQ-SHELL-159. Technique: partition. Oracle: specification.
    #[test]
    fn pwd_prints_the_directory_logically_and_with_p_physically() {
        let base = linked_directory("pwd");
        let base = base.display();
        let ran = ran_elsewhere(&format!(
            "cd {base}/linked; pwd; pwd -L; pwd --logical; pwd -P; pwd --physical; pwd -P -L"
        ));
        assert_eq!(ran.status, 0, "{}", ran.errors);
        assert_eq!(
            ran.output,
            format!(
                "{base}/linked\n{base}/linked\n{base}/linked\n{base}/real\n{base}/real\n{base}/linked\n"
            )
        );
    }

    /// Verifies: REQ-SHELL-354. Technique: partition. Oracle: specification.
    #[test]
    fn arguments_and_unknown_options_are_refused() {
        for script in ["pwd x", "pwd -x", "pwd --physical=yes"] {
            let ran = ran(script);
            assert_eq!((ran.output.as_str(), ran.status), ("", 2), "{script}");
            assert!(!ran.errors.is_empty(), "{script}");
        }
    }

    /// Verifies: REQ-SHELL-355. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_directory_removed_under_the_shell_cannot_be_printed_physically() {
        let base = linked_directory("pwd-gone");
        let mut shell = Shell::new();
        let back = std::env::current_dir().expect("the working directory");
        let ran = shell.ran(&format!("cd {}/real", base.display()));
        assert_eq!(ran.status, 0, "{}", ran.errors);
        std::fs::remove_dir_all(&base).expect("the directory removed");
        let ran = shell.ran("pwd -P; echo $status");
        std::env::set_current_dir(back).expect("the working directory back");
        assert_eq!(ran.output, "1\n");
        assert!(ran.errors.contains("realpath failed"), "{}", ran.errors);
    }

    /// Verifies: REQ-SHELL-159. Technique: partition. Oracle: specification.
    #[test]
    fn without_a_known_working_directory_pwd_prints_nothing_and_fails() {
        // A Shell of the test's own starts with no `$PWD` until it changes
        // directory.
        let ran = ran("pwd; echo $status");
        assert_eq!(ran.output, "1\n");
    }

    /// Verifies: REQ-SHELL-364. Technique: partition. Oracle: specification.
    #[test]
    fn help_shows_the_command_s_help() {
        let ran = ran(
            "function __fish_print_help; echo help for $argv; end; pwd -h\
             ; set -l answered $status; functions -e __fish_print_help; echo $answered",
        );
        assert_eq!((ran.output.as_str(), ran.status), ("help for pwd\n0\n", 0));
    }
}
