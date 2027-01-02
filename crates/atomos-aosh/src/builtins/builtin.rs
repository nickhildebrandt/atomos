// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/builtin.rs`; the message catalogue's
//! look-up and the `panic!` arm cut, its names by atomos's rules and its tests
//! added.
//!
//! The `builtin` builtin's options: the names of the builtins, and whether
//! one exists (`doc_src/cmds/builtin.rst`). Running a builtin by name,
//! `builtin NAME`, is the parser's, which reads `builtin` as a decoration.

use super::prelude::*;
use crate::{builtins::Error, error_format};

/// What `builtin` was asked to do.
#[derive(Default)]
struct Options {
    query: bool,
    list_names: bool,
}

/// Runs `builtin` with its options: `--names` lists every builtin, one per
/// line in the order of their names; `--query` succeeds where any of its
/// arguments names a builtin.
///
/// # Errors
///
/// 1 where `--query` finds no builtin; 2 for an unknown option, an option
/// with an argument it does not take, both or neither of `--query` and
/// `--names`.
pub fn r#builtin(
    parser: &mut Parser,
    streams: &mut IoStreams,
    argv: &mut [&wstr],
) -> BuiltinResult {
    let cmd = argv[0];
    let print_hints = false;
    let mut opts = Options::default();

    let shortopts: &wstr = L!("hnq");
    let longopts: &[WOption] = &[
        wopt(L!("help"), ArgType::NoArgument, 'h'),
        wopt(L!("names"), ArgType::NoArgument, 'n'),
        wopt(L!("query"), ArgType::NoArgument, 'q'),
    ];

    let mut w = WGetopter::new(shortopts, longopts, argv);
    while let Some(c) = w.next_opt() {
        match c {
            'q' => opts.query = true,
            'n' => opts.list_names = true,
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
            // `builtin` takes an argument, so it never answers ':'.
            _ => {
                builtin_unknown_option(parser, streams, cmd, argv[w.wopt_index - 1], print_hints);
                return Err(STATUS_INVALID_ARGS);
            }
        }
    }

    let optind = w.wopt_index;
    if opts.query && opts.list_names {
        error_format!(
            Error::INVALID_OPT_COMBO_WITH_CTX,
            L!("--query and --names are mutually exclusive")
        )
        .cmd(cmd)
        .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    }

    if opts.query {
        let found = argv[optind..].iter().any(|arg| builtin_exists(arg));
        return if found {
            Ok(SUCCESS)
        } else {
            Err(STATUS_CMD_ERROR)
        };
    }

    if opts.list_names {
        // The list is sorted by name.
        for name in builtin_get_names() {
            streams.out.appendln(name);
        }
        return Ok(SUCCESS);
    }

    // Neither: the help, as `command` and `time`, the other decorations, give it.
    builtin_print_help(parser, streams, cmd);
    Err(STATUS_INVALID_ARGS)
}

#[cfg(test)]
mod tests {
    use crate::builtins::tests::ran;

    /// Verifies: REQ-SHELL-23. Technique: partition. Oracle: specification.
    #[test]
    fn names_lists_every_builtin_once_in_sorted_order() {
        let ran = ran("builtin --names; builtin -n | count");
        let names: Vec<&str> = ran.output.lines().collect();
        let (listed, count) = names.split_at(names.len() - 1);
        let mut sorted = listed.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(listed, sorted.as_slice());
        assert_eq!(count, [listed.len().to_string().as_str()]);
        for documented in [
            "builtin",
            "cd",
            "command",
            "echo",
            "jobs",
            "set_color",
            "type",
        ] {
            assert!(listed.contains(&documented), "{documented} in {listed:?}");
        }
        assert_eq!((ran.errors.as_str(), ran.status), ("", 0));
    }

    /// Verifies: REQ-SHELL-24. Technique: partition. Oracle: specification.
    #[test]
    fn query_succeeds_where_any_name_is_a_builtin() {
        let ran = ran("builtin --query jobs; echo $status; \
             builtin -q g3_no_such_builtin jobs; echo $status; \
             builtin -q g3_no_such_builtin; echo $status; \
             builtin -q; echo $status");
        assert_eq!(ran.output, "0\n0\n1\n1\n");
        assert_eq!(ran.errors, "");
    }

    /// Verifies: REQ-SHELL-25. Technique: decision-table. Oracle: specification.
    #[test]
    fn query_and_names_together_are_refused_as_exclusive() {
        let ran = ran("builtin -nq string");
        assert_eq!(
            (ran.errors.as_str(), ran.status),
            (
                "builtin: invalid option combination, --query and --names are mutually exclusive\n",
                2
            )
        );
    }

    /// Verifies: REQ-SHELL-25. Technique: decision-table. Oracle: specification.
    #[test]
    fn refused_options_fail_with_status_two_and_name_the_builtin() {
        for script in [
            "builtin --query --names jobs",
            "builtin --g3-unknown",
            "builtin --names=x",
        ] {
            let ran = ran(script);
            assert_eq!((ran.output.as_str(), ran.status), ("", 2), "{script}");
            assert!(ran.errors.contains("builtin"), "{script}: {}", ran.errors);
        }
    }

    /// Verifies: REQ-SHELL-365, REQ-SHELL-476. Technique: partition. Oracle: specification.
    /// `--help` and `-h` print the builtin's page, compiled in from `doc_src`.
    #[test]
    fn help_is_asked_and_succeeds() {
        let ran = ran("builtin --help; echo $status; builtin -h; echo $status");
        let page = crate::builtins::page("builtin").text;
        assert_eq!(ran.output, format!("{page}0\n{page}0\n"));
    }

    /// Verifies: REQ-SHELL-25, REQ-SHELL-476. Technique: boundary. Oracle: specification.
    /// Neither option nor name prints the builtin's page, compiled in from
    /// `doc_src`, and ends with status two.
    #[test]
    fn neither_option_gives_the_help_and_status_two() {
        let ran = ran("builtin; echo $status");
        assert_eq!(
            ran.output,
            format!("{}2\n", crate::builtins::page("builtin").text)
        );
    }
}
