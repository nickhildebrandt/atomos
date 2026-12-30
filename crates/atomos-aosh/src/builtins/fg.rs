// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/fg.rs`; split by concern without
//! `unwrap`, the message catalogue's look-up cut, its names by atomos's rules
//! and its tests added.
//!
//! The `fg` builtin: brings a job under job control to the foreground,
//! resuming it if it is stopped (`doc_src/cmds/fg.rst`).

use std::rc::Rc;
use std::sync::PoisonError;

use atomos_aosh_common::STDIN_FD;
use atomos_aosh_util::perror;
use libc::STDIN_FILENO;
use nix::sys::termios::{self, tcsetattr};

use super::prelude::*;
use crate::builtins::Error;
use crate::env::EnvMode;
use crate::fds::make_fd_blocking;
use crate::parser::ParserEnvSetMode;
use crate::proc::{Job, JobGroupRef};
use crate::reader::{reader_save_screen_state, reader_write_title};
use crate::tokenizer::tok_command;
use crate::tty_handoff::TtyHandoff;
use crate::{error_format, error_text};

/// The job `fg` brings to the foreground, with its place in the parser's
/// list and its group (a job is built with one; one without could not be
/// brought): the most recent job under job control that can be, where `args`
/// is empty, or the one whose process ID `args` gives; none, the reason said,
/// where there is no such job or more than one is named.
fn chosen(
    parser: &Parser,
    streams: &mut IoStreams,
    cmd: &wstr,
    args: &[&wstr],
) -> Option<(usize, Rc<Job>, JobGroupRef)> {
    match args {
        [] => {
            // The last constructed job (the first in the job queue) that
            // can be brought to the foreground.
            let found = parser.jobs().iter().enumerate().find_map(|(pos, job)| {
                let suitable = job.is_constructed()
                    && !job.is_completed()
                    && ((job.is_stopped() || !job.is_foreground()) && job.wants_job_control());
                let group = job.group.clone().filter(|_| suitable)?;
                Some((pos, job.clone(), group))
            });
            if found.is_none() {
                error_text!(Error::NO_SUITABLE_JOBS)
                    .cmd(cmd)
                    .finish(streams);
            }
            found
        }
        [arg] => {
            let Ok(pid) = parse_pid(streams, cmd, arg) else {
                builtin_print_error_trailer(parser, streams.error, cmd);
                return None;
            };
            let Some((pos, job, group)) = parser
                .job_get_with_index_from_pid(pid)
                .filter(|(_, job)| job.is_constructed() && !job.is_completed())
                .and_then(|(pos, job)| {
                    let group = job.group.clone()?;
                    Some((pos, job, group))
                })
            else {
                error_format!("No suitable job: %d", pid)
                    .cmd(cmd)
                    .finish(streams);
                return None;
            };
            if !job.wants_job_control() {
                error_format!(
                    "Can't put job %d, '%s' to foreground because it is not under job control",
                    pid,
                    job.command()
                )
                .cmd(cmd)
                .finish(streams);
                return None;
            }
            Some((pos, job, group))
        }
        [first, ..] => {
            // More than one job is a syntax error; whether the first names
            // a job decides which: an ambiguous job, or no job.
            let found_job = parse_pid(streams, cmd, first)
                .is_ok_and(|pid| parser.job_get_from_pid(pid).is_some());
            let refusal = if found_job {
                error_text!("Ambiguous job")
            } else {
                error_format!("'%s' is not a job", first)
            };
            refusal.cmd(cmd).full_trailer(parser).finish(streams);
            None
        }
    }
}

/// Gives the terminal to `job`, the job at `job_pos` of the group `group`,
/// and resumes it in the foreground; whether it could be resumed.
fn bring_to_foreground(
    parser: &mut Parser,
    streams: &mut IoStreams,
    job_pos: usize,
    job: &Job,
    group: &JobGroupRef,
) -> BuiltinResult {
    let said = sprintf!(FOREGROUND_MESSAGE, job.job_id(), job.command());
    if streams.error_is_redirected {
        streams.error.appendln(&said);
    } else {
        // If we aren't redirecting, send output to real stderr, since stuff in sb_err won't get
        // printed until the command finishes.
        eprintf!("%s\n", said);
    }

    let first_token = tok_command(job.command());
    if !first_token.is_empty() {
        // Provide value for `status current-command`
        parser.libdata_mut().status_vars.command = first_token.clone();
        // Also provide a value for the deprecated fish 2.0 $_ variable
        parser.set_var_and_fire(
            L!("_"),
            ParserEnvSetMode::new(EnvMode::EXPORTED),
            vec![first_token],
        );
        // Provide value for `status current-commandline`
        parser.libdata_mut().status_vars.commandline = job.command().to_owned();
    }
    reader_write_title(job.command(), parser, true);

    // Note if tty transfer fails, we still try running the job.
    parser.job_promote_at(job_pos);
    let mut handoff = TtyHandoff::new(reader_save_screen_state);
    _ = make_fd_blocking(STDIN_FILENO);
    group.set_is_foreground(true);
    if job.entitled_to_terminal() {
        handoff.disable_tty_protocols();
    }
    if group.wants_terminal()
        && let Some(modes) = group
            .tmodes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        && tcsetattr(STDIN_FD, termios::SetArg::TCSADRAIN, modes).is_err()
    {
        perror("tcsetattr");
    }
    handoff.to_job_group(group);
    let resumed = job.resume();
    if resumed {
        job.continue_job(parser, /*block_io=*/ None);
    }
    if job.is_stopped() {
        handoff.save_tty_modes();
    }
    outcome(resumed)
}

/// What `fg` gives back: success where the job was told to continue.
fn outcome(resumed: bool) -> BuiltinResult {
    if resumed {
        Ok(SUCCESS)
    } else {
        Err(STATUS_CMD_ERROR)
    }
}

/// Runs `fg`: brings the most recent job under job control, or the one its
/// argument names, to the foreground.
///
/// # Errors
///
/// `STATUS_INVALID_ARGS` for an unknown option, no suitable job or more than
/// one named; `STATUS_CMD_ERROR` where the job could not be resumed.
pub fn fg(parser: &mut Parser, streams: &mut IoStreams, argv: &mut [&wstr]) -> BuiltinResult {
    let Some(&cmd) = argv.first() else {
        // Called with no arguments at all, not even its own name.
        return Err(STATUS_INVALID_ARGS);
    };
    let opts = HelpOnlyCmdOpts::read(argv, parser, streams)?;
    if opts.print_help {
        builtin_print_help(parser, streams, cmd);
        return Ok(SUCCESS);
    }
    let Some((job_pos, job, group)) = chosen(parser, streams, cmd, &argv[opts.optind..]) else {
        return Err(STATUS_INVALID_ARGS);
    };
    bring_to_foreground(parser, streams, job_pos, &job, &group)
}

#[cfg(test)]
mod tests {
    use super::{fg, outcome};
    use crate::builtins::tests::{Children, at_a_terminal};

    mod foreground {
        use std::rc::Rc;

        use super::{Children, at_a_terminal, fg};
        use crate::builtins::tests::{made_job, taken_out};

        /// Verifies: REQ-SHELL-217. Technique: partition. Oracle: specification.
        #[test]
        fn the_most_recent_job_is_said_resumed_and_waited_for() {
            let mut children = Children::new();
            // A job that stops itself, so that it is still there for `fg`
            // and ends once continued.
            let started = children
                .shell
                .ran("status job-control full; command sh -c 'kill -STOP $$' &; set p $last_pid");
            assert_eq!(started.errors, "");
            children.stopped("p");
            let ran = children.shell.ran("fg; echo $status; jobs; echo $status");
            assert_eq!(ran.output, "0\n1\n");
            assert_eq!(
                ran.errors,
                "Send job 1 (command sh -c 'kill -STOP $$' &) to foreground\n"
            );
            children.done();
        }

        /// Verifies: REQ-SHELL-217. Technique: partition. Oracle: specification.
        #[test]
        fn a_job_whose_command_has_no_first_word_is_continued_all_the_same() {
            // Every job a script puts under job control starts with a word;
            // one whose command text is empty stands in the place of the
            // stopped job, with its process and group. The title's
            // `status current-command` then names the program, as `aosh`
            // sets it at its start.
            _ = crate::common::PROGRAM_NAME.set(crate::prelude::L!("aosh"));
            let mut children = Children::new();
            let started = children
                .shell
                .ran("status job-control full; command sh -c 'kill -STOP $$' &; set p $last_pid");
            assert_eq!(started.errors, "");
            children.stopped("p");
            let stopped = Rc::clone(&children.shell.parser().jobs()[0]);
            let group = stopped.group.clone().expect("the job's group");
            let pid = stopped.processes()[0]
                .pid()
                .expect("the job's process")
                .get();
            taken_out(&mut children.shell, &stopped);
            made_job(&mut children.shell, "", pid, group);
            let ran = children.shell.ran("fg; echo $status");
            assert_eq!(
                (ran.output.as_str(), ran.errors.as_str()),
                ("0\n", "Send job 1 () to foreground\n")
            );
            children.done();
        }

        /// Verifies: REQ-SHELL-217. Technique: partition. Oracle: specification.
        #[test]
        fn a_stopped_job_named_by_its_process_or_number_is_continued() {
            let mut children = Children::new();
            let started = children
                .shell
                .ran("status job-control full; command sh -c 'kill -STOP $$' &; set p $last_pid");
            assert_eq!(started.errors, "");
            children.stopped("p");
            let ran = children.shell.ran("fg $p; echo $status");
            assert_eq!(ran.output, "0\n");
            assert_eq!(
                ran.errors,
                "Send job 1 (command sh -c 'kill -STOP $$' &) to foreground\n"
            );
            children.done();
        }

        /// Verifies: REQ-SHELL-217. Technique: state-transition. Oracle: specification.
        #[test]
        fn a_job_that_stops_again_in_the_foreground_is_left_in_the_list() {
            let mut children = Children::new();
            let ran = children.shell.ran(
                "status job-control full; command sh -c 'kill -STOP $$; kill -STOP $$' &; \
                 set p $last_pid; fg $p; echo $status; jobs -q; echo $status; kill -KILL $p",
            );
            assert_eq!(ran.output, "0\n0\n");
            assert!(
                ran.errors
                    .starts_with("Send job 1 (command sh -c 'kill -STOP $$; kill -STOP $$' &)"),
                "{}",
                ran.errors
            );
            children.done();
        }

        /// Verifies: REQ-SHELL-217. Technique: partition. Oracle: specification.
        #[test]
        fn at_a_terminal_the_message_bypasses_the_builtin_s_streams() {
            let mut children = Children::new();
            let started = children
                .shell
                .ran("status job-control full; command sh -c 'kill -STOP $$' &; set p $last_pid");
            assert_eq!(started.errors, "");
            children.stopped("p");
            let (output, errors, status) = at_a_terminal(&mut children.shell, fg, &["fg"]);
            assert_eq!((output.as_str(), errors.as_str(), status), ("", "", 0));
            children.done();
        }
    }

    mod refusals {
        use super::{Children, outcome};
        use crate::builtins::{BuiltinResultExt as _, STATUS_CMD_ERROR};

        /// Verifies: REQ-SHELL-422. Technique: decision-table. Oracle: specification.
        #[test]
        fn the_status_decided_is_one_where_the_job_was_not_continued() {
            assert_eq!(outcome(false).builtin_status_code(), STATUS_CMD_ERROR);
            assert_eq!(outcome(true).builtin_status_code(), 0);
        }

        /// Verifies: REQ-SHELL-218. Technique: partition. Oracle: specification.
        #[test]
        fn no_suitable_job_is_refused() {
            let mut children = Children::new();
            for (script, said) in [
                ("fg", "fg: There are no suitable jobs\n"),
                ("fg 999999", "fg: No suitable job: 999999\n"),
            ] {
                let ran = children.shell.ran(&format!("{script}; echo $status"));
                assert_eq!(
                    (ran.output.as_str(), ran.errors.as_str()),
                    ("2\n", said),
                    "{script}"
                );
            }
            let ran = children
                .shell
                .ran("command sleep infinity &; set p $last_pid; fg $p; echo $status; fg; echo $status; kill $p");
            assert_eq!(ran.output, "2\n2\n");
            assert!(
                ran.errors
                    .contains(", 'command sleep infinity &' to foreground because it is not under job control\n"),
                "{}",
                ran.errors
            );
            assert!(
                ran.errors.ends_with("fg: There are no suitable jobs\n"),
                "{}",
                ran.errors
            );
            children.done();
        }

        /// Verifies: REQ-SHELL-218. Technique: partition. Oracle: specification.
        #[test]
        fn a_malformed_or_second_job_is_refused() {
            let mut children = Children::new();
            let ran = children.shell.ran("fg foo; echo $status");
            assert_eq!(ran.output, "2\n");
            assert!(
                ran.errors
                    .starts_with("fg: 'foo' is not a valid process ID\n"),
                "{}",
                ran.errors
            );
            assert!(
                ran.errors
                    .contains("(Type 'help fg' for related documentation)")
            );
            let ran = children
                .shell
                .ran("command sleep infinity &; set p $last_pid; fg $p 1; echo $status; kill $p");
            assert_eq!(ran.output, "2\n");
            assert!(
                ran.errors.starts_with("fg: Ambiguous job\n"),
                "{}",
                ran.errors
            );
            let ran = children.shell.ran("fg 999999 1; echo $status");
            assert!(
                ran.errors.starts_with("fg: '999999' is not a job\n"),
                "{}",
                ran.errors
            );
            let ran = children.shell.ran("fg foo bar; echo $status");
            assert_eq!(ran.output, "2\n");
            assert!(
                ran.errors
                    .starts_with("fg: 'foo' is not a valid process ID\nfg: 'foo' is not a job\n"),
                "{}",
                ran.errors
            );
            children.done();
        }

        /// Verifies: REQ-SHELL-223, REQ-SHELL-425. Technique: partition. Oracle: specification.
        #[test]
        fn help_is_printed_by_the_help_function_and_unknown_options_are_refused() {
            let mut children = Children::new();
            let ran = children.shell.ran(
                "function __fish_print_help; echo help for $argv; end; \
                 fg -h; echo $status; fg --bogus; echo $status; functions -e __fish_print_help",
            );
            assert_eq!(ran.output, "help for fg\n0\n2\n");
            assert!(
                ran.errors.starts_with("fg: --bogus: unknown option\n"),
                "{}",
                ran.errors
            );
            children.done();
        }
    }

    /// Verifies: REQ-SHELL-425. Technique: boundary. Oracle: specification.
    #[test]
    fn a_call_without_even_its_own_name_is_refused_with_status_2() {
        let (output, errors, status) = crate::builtins::tests::at_a_terminal(
            &mut crate::builtins::tests::Shell::new(),
            super::fg,
            &[],
        );
        assert_eq!((output.as_str(), errors.as_str(), status), ("", "", 2));
    }
}
