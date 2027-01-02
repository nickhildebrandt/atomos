// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/history.rs`; its errors typed without
//! `unwrap` or `panic!`, its names by atomos's rules and its tests added.
//!
//! The `history` builtin: searches, deletes, appends to, saves, merges and
//! clears the history of interactive commands (`doc_src/cmds/history.rst`).

use super::prelude::*;
use crate::builtins::Error;
use crate::history::{self, History, history_id, in_private_mode};
use crate::reader::commandline_get_state;
use crate::{error_format, error_text};

/// The subcommands of `history`.
#[derive(Clone, Copy, PartialEq)]
enum Subcommand {
    Search,
    Delete,
    Clear,
    Merge,
    Save,
    ClearSession,
    Append,
}

impl Subcommand {
    /// The word the subcommand is written with.
    fn word(self) -> &'static wstr {
        match self {
            Subcommand::Search => L!("search"),
            Subcommand::Delete => L!("delete"),
            Subcommand::Clear => L!("clear"),
            Subcommand::Merge => L!("merge"),
            Subcommand::Save => L!("save"),
            Subcommand::ClearSession => L!("clear-session"),
            Subcommand::Append => L!("append"),
        }
    }

    /// The subcommand `word` names, if it names one.
    fn named(word: &wstr) -> Option<Self> {
        [
            Subcommand::Search,
            Subcommand::Delete,
            Subcommand::Clear,
            Subcommand::Merge,
            Subcommand::Save,
            Subcommand::ClearSession,
            Subcommand::Append,
        ]
        .into_iter()
        .find(|subcommand| subcommand.word() == word)
    }
}

/// What `history`'s options asked.
#[derive(Default)]
struct Options {
    subcommand: Option<Subcommand>,
    search_type: Option<history::SearchType>,
    show_time_format: Option<String>,
    max_items: Option<usize>,
    case_sensitive: bool,
    null_terminate: bool,
    reverse: bool,
    colour: Colour,
}

/// Note: Do not add new flags that represent subcommands. We're encouraging people to switch to
/// the non-flag subcommand form. While many of these flags are deprecated they must be
/// supported at least until fish 3.0 and possibly longer to avoid breaking everyones
/// config.fish and other scripts.
const SHORT_OPTIONS: &wstr = L!("CRcehmn:pt::z");
const LONG_OPTIONS: &[WOption] = &[
    wopt(L!("prefix"), ArgType::NoArgument, 'p'),
    wopt(L!("contains"), ArgType::NoArgument, 'c'),
    wopt(L!("help"), ArgType::NoArgument, 'h'),
    wopt(L!("show-time"), ArgType::OptionalArgument, 't'),
    wopt(L!("exact"), ArgType::NoArgument, 'e'),
    wopt(L!("max"), ArgType::RequiredArgument, 'n'),
    wopt(L!("null"), ArgType::NoArgument, 'z'),
    wopt(L!("case-sensitive"), ArgType::NoArgument, 'C'),
    wopt(L!("delete"), ArgType::NoArgument, '\x01'),
    wopt(L!("search"), ArgType::NoArgument, '\x02'),
    wopt(L!("save"), ArgType::NoArgument, '\x03'),
    wopt(L!("clear"), ArgType::NoArgument, '\x04'),
    wopt(L!("merge"), ArgType::NoArgument, '\x05'),
    wopt(L!("reverse"), ArgType::NoArgument, 'R'),
    wopt(L!("color"), ArgType::RequiredArgument, COLOUR_OPTION_CHAR),
];

/// Remembers the subcommand chosen; refuses a second (said here).
fn choose(
    cmd: &wstr,
    chosen: &mut Option<Subcommand>,
    subcommand: Subcommand,
    streams: &mut IoStreams,
) -> Result<(), ErrorCode> {
    if let Some(earlier) = *chosen {
        error_format!(Error::COMBO_EXCLUSIVE, earlier.word(), subcommand.word())
            .cmd(cmd)
            .finish(streams);
        return Err(STATUS_CMD_ERROR);
    }
    *chosen = Some(subcommand);
    Ok(())
}

/// Refuses the search options and any operand for a subcommand that takes
/// neither (said here).
fn refuse_arguments(
    opts: &Options,
    subcommand: Subcommand,
    cmd: &wstr,
    args: &[&wstr],
    streams: &mut IoStreams,
) -> Result<(), ErrorCode> {
    if opts.search_type.is_some() || opts.show_time_format.is_some() || opts.null_terminate {
        error_text!("subcommand takes no options")
            .subcmd(cmd, subcommand.word())
            .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    }
    if !args.is_empty() {
        error_format!(Error::UNEXP_ARG_COUNT, 0, args.len())
            .subcmd(cmd, subcommand.word())
            .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    }
    Ok(())
}

/// A count of `--max` or `-NUMBER`: a negative one limits nothing, as the
/// conversion fish made of it did.
fn maximum(number: i64) -> usize {
    usize::try_from(number).unwrap_or(usize::MAX)
}

/// Reads `history`'s options: the options and the index of the first
/// operand; `Ok(None)` where help was asked and printed.
fn options(
    cmd: &wstr,
    argv: &mut [&wstr],
    parser: &mut Parser,
    streams: &mut IoStreams,
) -> Result<Option<(Options, usize)>, ErrorCode> {
    let mut opts = Options::default();
    let mut print_help = false;
    let mut w = WGetopter::new(SHORT_OPTIONS, LONG_OPTIONS, argv);
    while let Some(opt) = w.next_opt() {
        match opt {
            '\x01' => choose(cmd, &mut opts.subcommand, Subcommand::Delete, streams)?,
            '\x02' => choose(cmd, &mut opts.subcommand, Subcommand::Search, streams)?,
            '\x03' => choose(cmd, &mut opts.subcommand, Subcommand::Save, streams)?,
            '\x04' => choose(cmd, &mut opts.subcommand, Subcommand::Clear, streams)?,
            '\x05' => choose(cmd, &mut opts.subcommand, Subcommand::Merge, streams)?,
            'C' => opts.case_sensitive = true,
            'R' => opts.reverse = true,
            'p' => opts.search_type = Some(history::SearchType::PrefixGlob),
            'c' => opts.search_type = Some(history::SearchType::ContainsGlob),
            'e' => opts.search_type = Some(history::SearchType::Exact),
            't' => {
                opts.show_time_format = Some(w.woptarg.unwrap_or(L!("# %c%n")).to_string());
            }
            // `-n` takes an argument, so the reader always gives one.
            'n' => {
                let word = w.woptarg.unwrap_or(L!(""));
                let Ok(number) = fish_wcstol(word) else {
                    error_format!(Error::NOT_NUMBER, word)
                        .cmd(cmd)
                        .finish(streams);
                    return Err(STATUS_INVALID_ARGS);
                };
                opts.max_items = Some(maximum(number));
            }
            'z' => opts.null_terminate = true,
            'h' => print_help = true,
            ':' => {
                builtin_missing_argument(
                    parser,
                    streams,
                    cmd,
                    None,
                    w.argv[w.wopt_index - 1],
                    true,
                );
                return Err(STATUS_INVALID_ARGS);
            }
            ';' => {
                builtin_unexpected_argument(parser, streams, cmd, w.argv[w.wopt_index - 1], true);
                return Err(STATUS_INVALID_ARGS);
            }
            // `--color` takes an argument, so the reader always gives one.
            COLOUR_OPTION_CHAR => {
                opts.colour = Colour::read(streams, cmd, w.woptarg.unwrap_or(L!("")))?;
            }
            // Every other answer of the reader is an option `history` does
            // not know; one of digits alone is a count, as in `-123`.
            _ => {
                let unknown = w.argv[w.wopt_index - 1];
                let Ok(number) = fish_wcstol(&unknown[1..]) else {
                    builtin_unknown_option(parser, streams, cmd, unknown, true);
                    return Err(STATUS_INVALID_ARGS);
                };
                opts.max_items = Some(maximum(number));
                w.remaining_text = L!("");
            }
        }
    }
    if print_help {
        builtin_print_help(parser, streams, cmd);
        return Ok(None);
    }
    Ok(Some((opts, w.wopt_index)))
}

/// Runs `history`: searches (the default), deletes, appends, saves, merges
/// or clears the history of interactive commands.
///
/// # Errors
///
/// `STATUS_INVALID_ARGS` for an unknown or a malformed option, two
/// subcommands, options or operands a subcommand does not take, or a merge in
/// private mode; `STATUS_CMD_ERROR` where a search found nothing.
pub fn history(parser: &mut Parser, streams: &mut IoStreams, args: &mut [&wstr]) -> BuiltinResult {
    let Some(&cmd) = args.first() else {
        // Called with no arguments at all, not even its own name.
        return Err(STATUS_INVALID_ARGS);
    };
    let Some((mut opts, mut optind)) = options(cmd, args, parser, streams)? else {
        return Ok(SUCCESS);
    };

    // Use the default history if we have none (which happens if invoked
    // non-interactively).
    let history = commandline_get_state(true)
        .history
        .unwrap_or_else(|| History::new(history_id(parser.vars())));

    // If a history command hasn't already been specified via a flag check the first word.
    if let Some(subcommand) = args.get(optind).and_then(|word| Subcommand::named(word)) {
        choose(cmd, &mut opts.subcommand, subcommand, streams).map_err(|_| STATUS_INVALID_ARGS)?;
        optind += 1;
    }

    // Every argument that we haven't consumed already is an argument for a subcommand (e.g., a
    // search term).
    let args = &args[optind..];
    let subcommand = opts.subcommand.unwrap_or(Subcommand::Search);
    match subcommand {
        Subcommand::Search => {
            let found = history.search(
                parser,
                streams,
                opts.search_type
                    .unwrap_or(history::SearchType::ContainsGlob),
                args,
                opts.show_time_format.as_deref(),
                opts.max_items.unwrap_or(usize::MAX),
                opts.case_sensitive,
                opts.null_terminate,
                opts.reverse,
                opts.colour.enabled(streams),
            );
            if !found {
                return Err(STATUS_CMD_ERROR);
            }
        }
        Subcommand::Delete => {
            if opts.search_type.unwrap_or(history::SearchType::Exact) != history::SearchType::Exact
            {
                error_text!("builtin history delete only supports --exact").finish(streams);
                return Err(STATUS_INVALID_ARGS);
            }
            if !opts.case_sensitive {
                error_text!("builtin history delete --exact requires --case-sensitive")
                    .finish(streams);
                return Err(STATUS_INVALID_ARGS);
            }
            for delete_string in args {
                history.remove(delete_string);
            }
        }
        Subcommand::Clear => {
            refuse_arguments(&opts, subcommand, cmd, args, streams)?;
            history.clear();
            history.save();
        }
        Subcommand::ClearSession => {
            refuse_arguments(&opts, subcommand, cmd, args, streams)?;
            history.clear_session();
            history.save();
        }
        Subcommand::Merge => {
            refuse_arguments(&opts, subcommand, cmd, args, streams)?;
            if in_private_mode(parser.vars()) {
                error_text!("can't merge history in private mode")
                    .cmd(cmd)
                    .finish(streams);
                return Err(STATUS_INVALID_ARGS);
            }
            history.incorporate_external_changes();
        }
        Subcommand::Save => {
            refuse_arguments(&opts, subcommand, cmd, args, streams)?;
            history.save();
        }
        Subcommand::Append => {
            for &arg in args {
                history.add_commandline(arg.to_owned());
            }
        }
    }
    Ok(SUCCESS)
}

#[cfg(test)]
mod tests {
    use crate::builtins::tests::{Ran, Shell};

    /// Runs `script` in a Shell whose history is the session's alone (an
    /// empty `fish_history`), first emptied and then given `items`, oldest
    /// first; never a history file.
    fn with_history(items: &[&str], script: &str) -> Ran {
        let mut shell = Shell::new();
        let appended: Vec<String> = items.iter().map(|item| format!("'{item}'")).collect();
        let prepared = shell.ran(&format!(
            "set -l fish_history ''; builtin history clear; builtin history append {}",
            appended.join(" ")
        ));
        assert_eq!((prepared.errors.as_str(), prepared.status), ("", 0));
        shell.ran(script)
    }

    mod searching {
        use super::with_history;

        const ITEMS: [&str; 4] = ["echo one", "ECHO two", "ls three", "echo four"];

        /// Verifies: REQ-SHELL-414. Technique: partition. Oracle: specification.
        #[test]
        fn every_item_is_printed_newest_first_without_a_word() {
            for script in ["history", "history search", "builtin history --search"] {
                let ran = with_history(&ITEMS, script);
                assert_eq!(
                    (ran.output.as_str(), ran.status),
                    ("echo four\nls three\nECHO two\necho one\n", 0),
                    "{script}"
                );
            }
        }

        /// Verifies: REQ-SHELL-206. Technique: partition. Oracle: specification.
        #[test]
        fn a_word_matches_items_containing_it_regardless_of_case() {
            let ran = with_history(&ITEMS, "history search echo");
            assert_eq!(ran.output, "echo four\nECHO two\necho one\n");
            let ran = with_history(&ITEMS, "history search --contains CHO");
            assert_eq!(ran.output, "echo four\nECHO two\necho one\n");
        }

        /// Verifies: REQ-SHELL-415. Technique: decision-table. Oracle: specification.
        #[test]
        fn prefix_exact_and_case_sensitive_narrow_the_match() {
            for (script, expected) in [
                (
                    "history search --prefix ech",
                    "echo four\nECHO two\necho one\n",
                ),
                ("history search -p o", ""),
                ("history search --exact 'echo one'", "echo one\n"),
                ("history search -e 'echo ONE'", "echo one\n"),
                ("history search -C echo", "echo four\necho one\n"),
                ("history search -C -e 'echo ONE'", ""),
                (
                    "history search --case-sensitive --prefix ECHO",
                    "ECHO two\n",
                ),
            ] {
                let ran = with_history(&ITEMS, script);
                assert_eq!(ran.output, expected, "{script}");
            }
        }

        /// Verifies: REQ-SHELL-415. Technique: boundary. Oracle: specification.
        #[test]
        fn the_maximum_limits_the_items_by_every_spelling_and_reverse_turns_the_order() {
            for (script, expected) in [
                ("history --max 2", "echo four\nls three\n"),
                ("history -n 1", "echo four\n"),
                ("history -n 0", ""),
                ("history -2", "echo four\nls three\n"),
                ("history -n -1", "echo four\nls three\nECHO two\necho one\n"),
                ("history -R", "echo one\nECHO two\nls three\necho four\n"),
                ("history --reverse -n 2", "ls three\necho four\n"),
            ] {
                let ran = with_history(&ITEMS, script);
                assert_eq!((ran.output.as_str(), ran.status), (expected, 0), "{script}");
            }
        }

        /// Verifies: REQ-SHELL-415. Technique: partition. Oracle: specification.
        #[test]
        fn null_ends_each_item_with_a_nul_and_show_time_prefixes_its_time() {
            let ran = with_history(&["a", "b"], "history --null");
            assert_eq!(ran.output, "b\0a\0");
            let ran = with_history(&["a"], "history --show-time='%Y='");
            let (year, item) = ran.output.split_once('=').expect("a year");
            assert!(
                year.len() == 4 && year.chars().all(|c| c.is_ascii_digit()),
                "{}",
                ran.output
            );
            assert_eq!(item, "a\n");
            let ran = with_history(&["a"], "history -t");
            assert!(
                ran.output.starts_with("# ") && ran.output.ends_with("\na\n"),
                "{}",
                ran.output
            );
        }

        /// Verifies: REQ-SHELL-416. Technique: partition. Oracle: specification.
        #[test]
        fn colour_always_highlights_never_and_auto_do_not_off_a_terminal() {
            let plain = with_history(&["echo a"], "history --color=never; history --color=auto");
            assert_eq!(plain.output, "echo a\necho a\n");
            let coloured = with_history(
                &["echo a"],
                "set -l fish_color_command blue; history --color=always",
            );
            assert!(coloured.output.contains('\x1b'), "{:?}", coloured.output);
            assert!(coloured.output.contains("echo"), "{:?}", coloured.output);
        }

        /// Verifies: REQ-SHELL-417. Technique: boundary. Oracle: specification.
        #[test]
        fn an_empty_word_is_refused() {
            let ran = with_history(&ITEMS, "history search ''");
            assert_eq!(ran.status, 1);
            assert_eq!(ran.errors, "Searching for the empty string isn't allowed");
        }
    }

    mod changing {
        use super::with_history;

        /// Verifies: REQ-SHELL-207. Technique: partition. Oracle: specification.
        #[test]
        fn delete_removes_exactly_the_items_equal_to_its_words() {
            let ran = with_history(
                &["keep", "gone", "Gone", "also gone"],
                "history delete --exact --case-sensitive gone 'also gone'; echo $status; history",
            );
            assert_eq!(ran.output, "0\nGone\nkeep\n");
            let ran = with_history(&["a", "b"], "history -C --delete b; history");
            assert_eq!(ran.output, "a\n");
        }

        /// Verifies: REQ-SHELL-207. Technique: partition. Oracle: specification.
        #[test]
        fn clear_and_clear_session_empty_the_session_s_history() {
            for subcommand in ["clear", "clear-session", "--clear"] {
                let ran = with_history(
                    &["a", "b"],
                    &format!("history {subcommand}; echo $status; history"),
                );
                assert_eq!(ran.output, "0\n", "{subcommand}");
            }
        }

        /// Verifies: REQ-SHELL-207. Technique: partition. Oracle: specification.
        #[test]
        fn append_adds_items_and_save_and_merge_keep_them() {
            let ran = with_history(
                &["a"],
                "history append b 'c d'; history save; echo $status; history; \
                 history --merge; echo $status",
            );
            assert_eq!(ran.output, "0\nc d\nb\na\n0\n");
            assert_eq!(ran.errors, "");
        }
    }

    mod refusals {
        use super::with_history;

        /// Verifies: REQ-SHELL-208. Technique: partition. Oracle: specification.
        #[test]
        fn delete_refuses_any_match_but_exact_and_case_sensitive() {
            let ran = with_history(&["a"], "history delete a; echo $status; history");
            assert_eq!(ran.output, "2\na\n");
            assert_eq!(
                ran.errors,
                "builtin history delete --exact requires --case-sensitive\n"
            );
            let ran = with_history(&["a"], "history delete --prefix -C a; echo $status");
            assert_eq!(ran.output, "2\n");
            assert_eq!(ran.errors, "builtin history delete only supports --exact\n");
        }

        /// Verifies: REQ-SHELL-208. Technique: decision-table. Oracle: specification.
        #[test]
        fn a_subcommand_without_options_or_words_refuses_them() {
            for (script, said) in [
                (
                    "history clear --prefix",
                    "history clear: subcommand takes no options\n",
                ),
                (
                    "history save -z",
                    "history save: subcommand takes no options\n",
                ),
                (
                    "history merge -t",
                    "history merge: subcommand takes no options\n",
                ),
                (
                    "history clear-session x",
                    "history clear-session: expected 0 arguments; got 1\n",
                ),
            ] {
                let ran = with_history(&["a"], &format!("{script}; echo $status; history"));
                assert_eq!(
                    (ran.output.as_str(), ran.errors.as_str()),
                    ("2\na\n", said),
                    "{script}"
                );
            }
        }

        /// Verifies: REQ-SHELL-208. Technique: partition. Oracle: specification.
        #[test]
        fn merge_is_refused_in_private_mode() {
            let ran = with_history(
                &["a"],
                "set -l fish_private_mode 1; history merge; echo $status",
            );
            assert_eq!(ran.output, "2\n");
            assert_eq!(ran.errors, "history: can't merge history in private mode\n");
        }

        /// Verifies: REQ-SHELL-208. Technique: partition. Oracle: specification.
        #[test]
        fn two_subcommands_are_refused() {
            let ran = with_history(&["a"], "history --delete --save; echo $status");
            assert_eq!(ran.output, "1\n");
            assert_eq!(
                ran.errors,
                "history: delete save: options cannot be used together\n"
            );
            let ran = with_history(&["a"], "history --save clear; echo $status; history");
            assert_eq!(ran.output, "2\na\n");
            assert_eq!(
                ran.errors,
                "history: save clear: options cannot be used together\n"
            );
        }

        /// Verifies: REQ-SHELL-208. Technique: partition. Oracle: specification.
        #[test]
        fn malformed_options_are_refused() {
            for (script, said) in [
                ("history -n x", "history: x: invalid integer\n"),
                (
                    "history --color=sometimes",
                    "history: Invalid value for '--color' option: 'sometimes'. Expected 'always', 'never', or 'auto'\n",
                ),
            ] {
                let ran = with_history(&["a"], &format!("{script}; echo $status"));
                assert_eq!(
                    (ran.output.as_str(), ran.errors.as_str()),
                    ("2\n", said),
                    "{script}"
                );
            }
            for (script, said) in [
                ("history -n", "history: -n: option requires an argument\n"),
                (
                    "history --prefix=a",
                    "history: --prefix=a: option does not take an argument\n",
                ),
                ("history -5x", "history: -5x: unknown option\n"),
            ] {
                let ran = with_history(&["a"], &format!("{script}; echo $status"));
                assert_eq!(ran.output, "2\n", "{script}");
                assert!(ran.errors.starts_with(said), "{script}: {}", ran.errors);
            }
        }

        /// Verifies: REQ-SHELL-223, REQ-SHELL-425, REQ-SHELL-476.
        /// Technique: partition. Oracle: specification.
        /// `-h` prints the builtin's page, compiled in from `doc_src`, once
        /// every option is read.
        #[test]
        fn help_prints_the_page_after_every_option_is_read() {
            let ran = with_history(
                &["a"],
                "history -h; echo $status; history --help -n x; echo $status",
            );
            assert_eq!(
                ran.output,
                format!("{}0\n2\n", crate::builtins::page("history").text)
            );
        }
    }

    /// Verifies: REQ-SHELL-425. Technique: boundary. Oracle: specification.
    #[test]
    fn a_call_without_even_its_own_name_is_refused_with_status_2() {
        let (output, errors, status) = crate::builtins::tests::at_a_terminal(
            &mut crate::builtins::tests::Shell::new(),
            super::history,
            &[],
        );
        assert_eq!((output.as_str(), errors.as_str(), status), ("", "", 2));
    }
}
