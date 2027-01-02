// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/bg.rs`; the message catalogue's look-up
//! cut, its names by atomos's rules and its tests added.
//!
//! The `bg` builtin: sends jobs under job control to the background,
//! resuming them if they are stopped (`doc_src/cmds/bg.rst`).

use std::{collections::HashSet, rc::Rc};

use super::prelude::*;
use crate::{builtins::Error, error_format, error_text, proc::Pid};

/// Sends the job at `job_pos` of the parser's list to the background and
/// resumes it, the job then the most recent; refuses a job not under job
/// control.
fn send_to_bg(
    parser: &mut Parser,
    streams: &mut IoStreams,
    cmd: &wstr,
    job_pos: usize,
) -> BuiltinResult {
    {
        let jobs = parser.jobs();
        if !jobs[job_pos].wants_job_control() {
            let job = &jobs[job_pos];
            error_format!(
                "Can't put job %s, '%s' to background because it is not under job control",
                job.job_id().to_wstring(),
                &job.command_str
            )
            .cmd(cmd)
            .finish(streams);
            return Err(STATUS_CMD_ERROR);
        }

        let job = &jobs[job_pos];
        streams.error.appendln(&sprintf!(
            "Send job %s '%s' to background",
            job.job_id().to_wstring(),
            &job.command_str
        ));

        job.group().set_is_foreground(false);

        if !job.resume() {
            return Err(STATUS_CMD_ERROR);
        }
    }
    parser.job_promote_at(job_pos);

    Ok(SUCCESS)
}

/// Runs `bg`: sends the most recent stopped job, or the jobs of the process
/// IDs its arguments give, to the background.
///
/// # Errors
///
/// `STATUS_INVALID_ARGS` for an unknown option or an argument that is no
/// process ID; `STATUS_CMD_ERROR` where there is no suitable job or a job is
/// not under job control or cannot be resumed.
pub fn bg(parser: &mut Parser, streams: &mut IoStreams, args: &mut [&wstr]) -> BuiltinResult {
    let Some(&cmd) = args.first() else {
        // Called with no arguments at all, not even its own name.
        return Err(STATUS_INVALID_ARGS);
    };
    let opts = HelpOnlyCmdOpts::read(args, parser, streams)?;
    if opts.print_help {
        builtin_print_help(parser, streams, cmd);
        return Ok(SUCCESS);
    }

    if opts.optind == args.len() {
        // No jobs were specified so use the most recent (i.e., last) job.
        let job_pos = {
            let jobs = parser.jobs();
            jobs.iter()
                .position(|job| job.is_stopped() && job.wants_job_control() && !job.is_completed())
        };

        let Some(job_pos) = job_pos else {
            error_text!(Error::NO_SUITABLE_JOBS)
                .cmd(cmd)
                .finish(streams);
            return Err(STATUS_CMD_ERROR);
        };

        return send_to_bg(parser, streams, cmd, job_pos);
    }

    // The user specified at least one job to be backgrounded.
    // If one argument is not a valid pid (i.e. integer >= 0), fail without backgrounding anything,
    // but still print errors for all of them.
    let mut status: BuiltinResult = Ok(SUCCESS);
    let pids: Vec<Pid> = args[opts.optind..]
        .iter()
        .filter_map(|arg| {
            let pid = parse_pid(streams, cmd, arg);
            if pid.is_err() {
                status = Err(STATUS_INVALID_ARGS);
            }
            pid.ok()
        })
        .collect();

    status?;

    // Background all existing jobs that match the pids.
    // Non-existent jobs aren't an error, but information about them is useful.
    let mut seen = HashSet::new();
    for pid in pids {
        if let Some((job_pos, job)) = parser.job_get_with_index_from_pid(pid) {
            if seen.insert(Rc::as_ptr(&job)) {
                send_to_bg(parser, streams, cmd, job_pos)?;
            }
        } else {
            error_format!(Error::COULD_NOT_FIND_JOB, pid)
                .cmd(cmd)
                .finish(streams);
        }
    }

    Ok(SUCCESS)
}

#[cfg(test)]
mod tests {
    use crate::builtins::tests::Children;

    /// Verifies: REQ-SHELL-219. Technique: partition. Oracle: specification.
    #[test]
    fn the_most_recent_stopped_job_is_said_and_resumed_in_the_background() {
        let mut children = Children::new();
        let started = children.shell.ran(
            "status job-control full; command sleep infinity &; set p $last_pid; kill -STOP $p",
        );
        assert_eq!(started.errors, "");
        children.stopped("p");
        let ran = children.shell.ran("jobs; bg; echo $status; jobs; kill $p");
        let lines: Vec<&str> = ran.output.lines().collect();
        assert_eq!(lines.len(), 3, "{}", ran.output);
        assert!(
            lines[0].ends_with("\tstopped\tcommand sleep infinity &"),
            "{}",
            lines[0]
        );
        assert_eq!(lines[1], "0");
        assert!(
            lines[2].ends_with("\trunning\tcommand sleep infinity &"),
            "{}",
            lines[2]
        );
        assert_eq!(
            ran.errors,
            "Send job 1 'command sleep infinity &' to background\n"
        );
        children.done();
    }

    /// Verifies: REQ-SHELL-219. Technique: partition. Oracle: specification.
    #[test]
    fn named_jobs_are_each_sent_once_and_an_unknown_one_is_said() {
        let mut children = Children::new();
        let started = children.shell.ran(
            "status job-control full; command sleep infinity &; set p $last_pid; kill -STOP $p",
        );
        assert_eq!(started.errors, "");
        children.stopped("p");
        let ran = children.shell.ran("bg $p $p 999999; echo $status; kill $p");
        assert_eq!(ran.output, "0\n");
        assert_eq!(
            ran.errors,
            "Send job 1 'command sleep infinity &' to background\nbg: Could not find job '999999'\n"
        );
        children.done();
    }

    /// Verifies: REQ-SHELL-220. Technique: partition. Oracle: specification.
    #[test]
    fn a_malformed_process_id_sends_nothing_to_the_background() {
        let mut children = Children::new();
        let started = children.shell.ran(
            "status job-control full; command sleep infinity &; set p $last_pid; kill -STOP $p",
        );
        assert_eq!(started.errors, "");
        children.stopped("p");
        let ran = children
            .shell
            .ran("bg $p banana; echo $status; jobs; kill -CONT $p; kill $p");
        let lines: Vec<&str> = ran.output.lines().collect();
        assert_eq!(lines[0], "2");
        assert!(
            lines[1].ends_with("\tstopped\tcommand sleep infinity &"),
            "{}",
            ran.output
        );
        assert_eq!(ran.errors, "bg: 'banana' is not a valid process ID\n");
        children.done();
    }

    /// Verifies: REQ-SHELL-423. Technique: partition. Oracle: specification.
    #[test]
    fn no_stopped_job_or_one_without_job_control_is_refused() {
        let mut children = Children::new();
        let ran = children.shell.ran("bg; echo $status");
        assert_eq!(
            (ran.output.as_str(), ran.errors.as_str()),
            ("1\n", "bg: There are no suitable jobs\n")
        );
        let ran = children
            .shell
            .ran("command sleep infinity &; set p $last_pid; bg $p; echo $status; kill $p");
        assert_eq!(ran.output, "1\n");
        assert_eq!(
            ran.errors,
            "bg: Can't put job 1, 'command sleep infinity &' to background because it is not under job control\n"
        );
        children.done();
    }

    /// Verifies: REQ-SHELL-223, REQ-SHELL-425, REQ-SHELL-476.
    /// Technique: partition. Oracle: specification.
    /// `-h` prints the builtin's page, compiled in from `doc_src`.
    #[test]
    fn help_prints_the_page_and_unknown_options_are_refused() {
        let mut children = Children::new();
        let ran = children
            .shell
            .ran("bg -h; echo $status; bg -23 1; echo $status");
        assert_eq!(
            ran.output,
            format!("{}0\n2\n", crate::builtins::page("bg").text)
        );
        assert!(
            ran.errors.starts_with("bg: -23: unknown option\n"),
            "{}",
            ran.errors
        );
        children.done();
    }

    /// Verifies: REQ-SHELL-425. Technique: boundary. Oracle: specification.
    #[test]
    fn a_call_without_even_its_own_name_is_refused_with_status_2() {
        let (output, errors, status) = crate::builtins::tests::at_a_terminal(
            &mut crate::builtins::tests::Shell::new(),
            super::bg,
            &[],
        );
        assert_eq!((output.as_str(), errors.as_str(), status), ("", "", 2));
    }
}
