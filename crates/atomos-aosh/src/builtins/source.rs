// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/source.rs`; its names by atomos's rules,
//! its assertion cut, a terminal on standard input asked by std in place of
//! nix, its items documented and tests added.
//!
//! The `source` builtin, also `.`: runs the commands of a file, or of
//! standard input, in the current Shell as a block of their own
//! (`doc_src/cmds/source.rst`).

use std::io::IsTerminal as _;
use std::os::fd::AsRawFd as _;

use atomos_aosh_common::{FilenameRef, escape};
use atomos_aosh_widestring::str2wcstring;
use atomos_syscall::fs::{Mode, OFlags};

use super::prelude::*;
use crate::{
    builtins::Error, error_format, error_text, fds::wopen_cloexec, parser::Block,
    reader::reader_read,
};

/// Runs `source`: evaluates the contents of a file, or of standard input,
/// in the current context, with the arguments after the file's name as
/// `$argv`.
///
/// # Errors
///
/// The status 2 for an unknown option, 1 where the file cannot be opened
/// or read or standard input is closed or a terminal, and otherwise the
/// status of the last command run, where it is not 0.
pub fn source(parser: &mut Parser, streams: &mut IoStreams, args: &mut [&wstr]) -> BuiltinResult {
    let count = args.len();

    let opts = HelpOnlyCmdOpts::read(args, parser, streams)?;
    let cmd = args[0];

    if opts.print_help {
        builtin_print_help(parser, streams, cmd);
        return Ok(SUCCESS);
    }

    // If we open a file, this ensures it stays open until the end of scope.
    let opened_file;

    // The fd that we read from, either from opened_fd or stdin.
    let fd;
    let func_filename;
    let optind = opts.optind;

    if count == optind || args[optind] == "-" {
        if streams.is_stdin_closed() {
            error_text!(Error::STDIN_CLOSED).cmd(cmd).finish(streams);
            return Err(STATUS_CMD_ERROR);
        }
        // Either a bare `source` which means to implicitly read from stdin or an explicit `-`.
        if count == optind
            && streams
                .stdin_file
                .as_ref()
                .is_some_and(|file| file.is_terminal())
        {
            // Don't implicitly read from the terminal.
            error_text!("missing filename argument or input redirection")
                .cmd(cmd)
                .finish(streams);
            return Err(STATUS_CMD_ERROR);
        }
        func_filename = FilenameRef::new(L!("-").to_owned());
        fd = streams.stdin_fd();
    } else {
        match wopen_cloexec(args[optind], OFlags::RDONLY, Mode::empty()) {
            Ok(file) => {
                opened_file = file;
            }
            Err(error) => {
                let escaped = escape(args[optind]);
                error_format!("Error encountered while sourcing file '%s':", &escaped)
                    .append_to_message('\n')
                    .append_to_message(
                        &Error::new(str2wcstring(crate::wutil::errno_text(error)))
                            .cmd(cmd)
                            .said(),
                    )
                    .cmd(cmd)
                    .finish(streams);

                return Err(STATUS_CMD_ERROR);
            }
        }

        fd = opened_file.as_raw_fd();

        func_filename = FilenameRef::new(args[optind].to_owned());
    }

    let source_block = parser.push_block(Block::source_block(func_filename.clone()));
    let _filename_push = parser
        .current_filename
        .scoped_replace(Some(func_filename.clone()));

    // Construct argv for the sourced file from our remaining args.
    // This is slightly subtle. If this is a bare `source` with no args then `argv + optind` already
    // points to the end of argv. Otherwise we want to skip the file name to get to the args if any.
    let remaining_args = &args[optind + usize::from(count != optind)..];
    let argv_list = remaining_args.iter().map(|&arg| arg.to_owned()).collect();
    parser.vars().set_argv(argv_list, parser.is_repainting());

    let read = reader_read(parser, fd, streams.io_chain);

    parser.pop_block(source_block);

    match read {
        Ok(()) => BuiltinResult::from_dynamic(parser.last_status()),
        Err(error) => {
            let escaped = escape(&func_filename);
            error_format!(
                "Error while reading file '%s'",
                if escaped == "-" {
                    L!("<stdin>")
                } else {
                    &escaped
                }
            )
            .cmd(cmd)
            .finish(streams);
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    mod files {
        use std::io::Write as _;

        use crate::builtins::tests::ran;

        /// A file in the test's own directory holding `text`.
        fn script(text: &str) -> crate::tests::prelude::ScratchFile {
            let mut file = crate::tests::prelude::ScratchFile::new();
            file.file_mut()
                .write_all(text.as_bytes())
                .expect("the script written");
            file
        }

        /// Verifies: REQ-SHELL-62. Technique: partition. Oracle: specification.
        #[test]
        fn a_sourced_file_runs_in_the_current_shell_with_the_arguments_after_it() {
            let file = script("set -g g2_sourced yes; echo argv: $argv; false\n");
            let path = file.path().display();
            let outcome = ran(&format!(
                "source {path} a 'b c'; echo $status $g2_sourced; . {path}; echo $status; \
                 set -e g2_sourced"
            ));
            assert_eq!(outcome.output, "argv: a b c\n1 yes\nargv:\n1\n");
        }

        /// Verifies: REQ-SHELL-62. Technique: partition. Oracle: specification.
        #[test]
        fn a_sourced_file_s_local_variables_stay_in_its_scope() {
            let file = script("set -l g2_local inside\n");
            let outcome = ran(&format!(
                "source {}; set -q g2_local; echo $status",
                file.path().display()
            ));
            assert_eq!(outcome.output, "1\n");
        }

        /// Verifies: REQ-SHELL-62. Technique: partition. Oracle: specification.
        #[test]
        fn an_empty_file_runs_nothing_and_leaves_the_last_status() {
            let outcome =
                ran("true; source /dev/null; echo $status; false; source /dev/null; echo $status");
            assert_eq!(outcome.output, "0\n1\n");
        }

        /// Verifies: REQ-SHELL-63. Technique: partition. Oracle: specification.
        #[test]
        fn a_file_that_cannot_be_opened_or_read_fails_the_command() {
            let outcome = ran("source g2-unknown-file; echo $status");
            assert_eq!(outcome.output, "1\n");
            assert!(
                outcome.errors.starts_with(
                    "source: Error encountered while sourcing file 'g2-unknown-file':\nsource: "
                ),
                "{}",
                outcome.errors
            );
            let outcome = ran("source /; echo $status");
            assert_eq!(outcome.output, "1\n");
            assert!(
                outcome
                    .errors
                    .contains("source: Error while reading file '/'\n"),
                "{}",
                outcome.errors
            );
        }
    }

    mod input {
        use atomos_syscall::pseudo_terminal;

        use crate::builtins::tests::ran;

        /// Verifies: REQ-SHELL-62. Technique: partition. Oracle: specification.
        #[test]
        fn standard_input_is_sourced_bare_or_by_a_dash() {
            let outcome = ran(
                "echo 'echo from input: $argv' | source; echo 'echo dash: $argv' | source - x y",
            );
            assert_eq!(outcome.output, "from input:\ndash: x y\n");
        }

        /// Verifies: REQ-SHELL-63. Technique: partition. Oracle: specification.
        #[test]
        fn closed_standard_input_is_refused() {
            let outcome = ran("source <&-; echo $status; source - <&-; echo $status");
            assert_eq!(outcome.output, "1\n1\n");
            assert_eq!(
                outcome.errors,
                "source: stdin is closed\nsource: stdin is closed\n"
            );
        }

        /// Verifies: REQ-SHELL-63. Technique: partition. Oracle: specification.
        #[test]
        fn a_terminal_is_never_read_without_a_file_or_dash() {
            let terminal = pseudo_terminal::open().expect("a pseudo-terminal");
            let outcome = ran(&format!(
                "source < {}; echo $status",
                terminal.path().display()
            ));
            assert_eq!(outcome.output, "1\n");
            assert_eq!(
                outcome.errors,
                "source: missing filename argument or input redirection\n"
            );
        }

        /// Verifies: REQ-SHELL-63. Technique: partition. Oracle: specification.
        #[test]
        fn a_failed_read_of_standard_input_names_it_stdin() {
            let outcome = ran("source - < /; echo $status");
            assert_eq!(outcome.output, "1\n");
            assert!(
                outcome
                    .errors
                    .contains("source: Error while reading file '<stdin>'\n"),
                "{}",
                outcome.errors
            );
        }

        /// Verifies: REQ-SHELL-343, REQ-SHELL-476. Technique: partition. Oracle: specification.
        /// `--help` prints the builtin's page, compiled in from `doc_src`.
        #[test]
        fn source_help_prints_its_page() {
            let outcome = ran("source --help; echo $status");
            assert_eq!(
                outcome.output,
                format!("{}0\n", crate::builtins::page("source").text)
            );
        }
    }
}
