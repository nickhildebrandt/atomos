// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/command.rs`; the `panic!` arm cut, its
//! names by atomos's rules and its tests added.
//!
//! The `command` builtin's options: where a program of `PATH` is, and
//! whether there is one (`doc_src/cmds/command.rst`). Running a program by
//! name, `command NAME`, is the parser's, which reads `command` as a
//! decoration.

use super::prelude::*;
use crate::path::{path_get_path, path_get_paths};

/// What `command` was asked to do.
#[derive(Default)]
struct Options {
    all: bool,
    quiet: bool,
    find_path: bool,
}

/// Runs `command` with its options: `--search` prints the program each
/// name runs, `--all` every program of that name in the order of `PATH`,
/// `--query` prints nothing and answers by its status alone.
///
/// # Errors
///
/// 127 where no name is found; 2 for an unknown option, an option with an
/// argument it does not take, or none of `--all`, `--query` and `--search`.
pub fn r#command(
    parser: &mut Parser,
    streams: &mut IoStreams,
    argv: &mut [&wstr],
) -> BuiltinResult {
    let cmd = argv[0];
    let print_hints = false;
    let mut opts = Options::default();

    let shortopts: &wstr = L!("hasqv");
    let longopts: &[WOption] = &[
        wopt(L!("help"), ArgType::NoArgument, 'h'),
        wopt(L!("all"), ArgType::NoArgument, 'a'),
        wopt(L!("query"), ArgType::NoArgument, 'q'),
        wopt(L!("quiet"), ArgType::NoArgument, 'q'),
        wopt(L!("search"), ArgType::NoArgument, 's'),
    ];

    let mut w = WGetopter::new(shortopts, longopts, argv);
    while let Some(c) = w.next_opt() {
        match c {
            'a' => opts.all = true,
            'q' => opts.quiet = true,
            // -s and -v are aliases.
            's' | 'v' => opts.find_path = true,
            'h' => {
                builtin_print_help(parser, streams, cmd);
                return Ok(SUCCESS);
            }
            ';' => {
                builtin_unexpected_argument(
                    parser,
                    streams,
                    cmd,
                    argv[w.wopt_index - 1],
                    print_hints,
                );
                return Err(STATUS_INVALID_ARGS);
            }
            // The reader answers every other option with '?': no option of
            // `command` takes an argument, so it never answers ':'.
            _ => {
                builtin_unknown_option(parser, streams, cmd, argv[w.wopt_index - 1], print_hints);
                return Err(STATUS_INVALID_ARGS);
            }
        }
    }

    let optind = w.wopt_index;
    // Quiet implies find_path.
    if !opts.find_path && !opts.all && !opts.quiet {
        builtin_print_help(parser, streams, cmd);
        return Err(STATUS_INVALID_ARGS);
    }

    let mut found = false;
    for arg in &argv[optind..] {
        let paths = if opts.all {
            path_get_paths(arg, parser.vars())
        } else {
            path_get_path(arg, parser.vars()).into_iter().collect()
        };
        if paths.is_empty() {
            continue;
        }
        found = true;
        if opts.quiet {
            return Ok(SUCCESS);
        }
        // Without --all, the one path found.
        for path in &paths {
            streams.out.appendln(path);
        }
    }

    if found {
        Ok(SUCCESS)
    } else {
        Err(STATUS_CMD_UNKNOWN)
    }
}

#[cfg(test)]
mod tests {
    use crate::builtins::tests::{Ran, Shell};

    /// A Shell whose `PATH` is a directory of the test's own, holding the
    /// programs `g3_tool` and `g3_other` and a file `g3_plain` that is no
    /// program, and a second directory holding a second `g3_tool`.
    fn in_path(script: &str) -> (Ran, String, String) {
        use std::os::unix::fs::PermissionsExt as _;
        let first = atomos_aosh_tempfile::new_dir().expect("a directory");
        let second = atomos_aosh_tempfile::new_dir().expect("a directory");
        for (directory, name, mode) in [
            (&first, "g3_tool", 0o755),
            (&first, "g3_other", 0o755),
            (&first, "g3_plain", 0o644),
            (&second, "g3_tool", 0o755),
        ] {
            let path = directory.path().join(name);
            std::fs::write(&path, "#!/bin/sh\n").expect("a program");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
                .expect("its mode");
        }
        let first = first.path().to_str().expect("UTF-8").to_owned();
        let second = second.path().to_str().expect("UTF-8").to_owned();
        // The Shell's local PATH: the global variables are the process's.
        let ran = Shell::new().ran(&format!("set -lx PATH {first} {second}; {script}"));
        (ran, first, second)
    }

    /// Verifies: REQ-SHELL-26. Technique: partition. Oracle: specification.
    #[test]
    fn search_prints_the_first_program_of_each_name_in_path_order() {
        let (ran, first, _) = in_path(
            "command --search g3_tool g3_missing g3_other; command -v g3_tool; command -s g3_plain",
        );
        assert_eq!(
            ran.output,
            format!("{first}/g3_tool\n{first}/g3_other\n{first}/g3_tool\n")
        );
        assert_eq!(ran.status, 127, "g3_plain is no program");
    }

    /// Verifies: REQ-SHELL-26. Technique: partition. Oracle: specification.
    #[test]
    fn all_prints_every_program_of_the_name_in_path_order() {
        let (ran, first, second) = in_path("command --all g3_tool; command -a g3_missing");
        assert_eq!(ran.output, format!("{first}/g3_tool\n{second}/g3_tool\n"));
        assert_eq!(ran.status, 127);
    }

    /// Verifies: REQ-SHELL-27. Technique: partition. Oracle: specification.
    #[test]
    fn query_prints_nothing_and_answers_by_its_status() {
        let (ran, _, _) = in_path(
            "command --query g3_missing g3_tool; echo $status; command -q g3_missing; echo $status; \
             command --quiet g3_other; echo $status; command -sq g3_tool; echo $status; \
             command -vq g3_missing; echo $status",
        );
        assert_eq!(ran.output, "0\n127\n0\n0\n127\n");
        assert_eq!(ran.errors, "");
    }

    /// Verifies: REQ-SHELL-28. Technique: decision-table. Oracle: specification.
    #[test]
    fn refused_options_fail_with_status_two_and_name_the_command() {
        for script in [
            "command --g3-unknown ls",
            "command --search=x ls",
            "command -x ls",
        ] {
            let (ran, _, _) = in_path(script);
            assert_eq!((ran.output.as_str(), ran.status), ("", 2), "{script}");
            assert!(ran.errors.contains("command:"), "{script}: {}", ran.errors);
        }
    }

    /// Verifies: REQ-SHELL-28, REQ-SHELL-476. Technique: partition. Oracle: specification.
    /// The help given, without a search option and for `--help`, is the
    /// builtin's page, compiled in from `doc_src`.
    #[test]
    fn without_a_search_option_the_help_is_given_and_status_is_two() {
        let (ran, _, _) =
            in_path("builtin command g3_tool; echo $status; builtin command --help; echo $status");
        let page = crate::builtins::page("command").text;
        assert_eq!(ran.output, format!("{page}2\n{page}0\n"));
    }
}
