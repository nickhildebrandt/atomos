// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/disown.rs`; the builtin's name read by a
//! guard, a stopped job's group continued through atomos-syscall-process in
//! place of nix, its names by atomos's rules and its tests added.
//!
//! The `disown` builtin: removes jobs from the Shell's list of jobs, so that
//! they go on after it ends; a stopped one is first told to continue
//! (`doc_src/cmds/disown.rst`).

use atomos_syscall_process::process::{Pid, Signal, kill_process_group};

use super::prelude::*;
use crate::builtins::Error;
use crate::proc::{Job, add_disowned_job};
use crate::{error_format, error_text};

/// Asks the parser to forget `job` (it does so when the job list is next
/// pruned), after telling a stopped job to continue (said on standard
/// error); a job already disowned is left as it is.
fn disown_job(cmd: &wstr, streams: &mut IoStreams, job: &Job) {
    // Nothing to do if already disowned.
    if job.flags().disown_requested {
        return;
    }

    // Stopped disowned jobs must be manually signaled; explain how to do so.
    let pgid = job.pgid();
    if job.is_stopped() {
        if let Some(group) = pgid.and_then(|pgid| Pid::from_raw(pgid.get())) {
            _ = kill_process_group(group, Signal::CONT);
        }
        error_format!(
            "job %d ('%s') was stopped and has been signalled to continue.",
            job.job_id(),
            &job.command_str
        )
        .cmd(cmd)
        .finish(streams);
    }

    // We cannot directly remove the job from the jobs() list as `disown` might be called
    // within the context of a subjob which will cause the parent job to crash in exec_job().
    // Instead, we set a flag and the parser removes the job from the jobs list later.
    job.flags_mut().disown_requested = true;
    add_disowned_job(job);
}

/// Runs `disown`: removes the most recent job, or the jobs of the process
/// IDs its arguments give, from the list of jobs.
///
/// # Errors
///
/// `STATUS_INVALID_ARGS` for an unknown option or an argument that is no
/// process ID; `STATUS_CMD_ERROR` where there is no suitable job.
pub fn disown(parser: &mut Parser, streams: &mut IoStreams, args: &mut [&wstr]) -> BuiltinResult {
    let Some(&cmd) = args.first() else {
        // Called with no arguments at all, not even its own name.
        return Err(STATUS_INVALID_ARGS);
    };
    let opts = HelpOnlyCmdOpts::read(args, parser, streams)?;
    if opts.print_help {
        builtin_print_help(parser, streams, cmd);
        return Ok(SUCCESS);
    }

    let mut status: BuiltinResult;
    if opts.optind == args.len() {
        // Select last constructed job (ie first job in the job queue) that is possible to disown.
        // Stopped jobs can be disowned (they will be continued).
        // Foreground jobs can be disowned.
        // Even jobs that aren't under job control can be disowned!
        let job = parser
            .jobs()
            .iter()
            .find(|job| job.is_constructed() && !job.is_completed())
            .cloned();
        if let Some(job) = job {
            disown_job(cmd, streams, &job);
            status = Ok(SUCCESS);
        } else {
            error_text!(Error::NO_SUITABLE_JOBS)
                .cmd(cmd)
                .finish(streams);
            status = Err(STATUS_CMD_ERROR);
        }
    } else {
        status = Ok(SUCCESS);

        // If one argument is not a valid pid (i.e. integer >= 0), fail without disowning anything,
        // but still print errors for all of them.
        // Non-existent jobs aren't an error, but information about them is useful.
        let mut jobs: Vec<_> = args[opts.optind..]
            .iter()
            .filter_map(|arg| {
                let pid = match parse_pid(streams, cmd, arg) {
                    Ok(pid) => pid,
                    Err(code) => {
                        status = Err(code);
                        return None;
                    }
                };
                parser.job_get_from_pid(pid).or_else(|| {
                    // Valid identifier but no such job
                    error_format!(Error::COULD_NOT_FIND_JOB, pid)
                        .cmd(cmd)
                        .finish(streams);
                    None
                })
            })
            .collect();

        status?;

        // One PID/JID may be repeated or multiple PIDs may refer to the same job;
        // include the job only once.
        jobs.sort_unstable_by_key(|job| job.job_id());
        jobs.dedup_by_key(|job| job.job_id());

        // Disown all target jobs.
        for job in jobs {
            disown_job(cmd, streams, &job);
        }
    }

    status
}

#[cfg(test)]
mod tests {
    use crate::builtins::tests::Children;

    /// Verifies: REQ-SHELL-221. Technique: partition. Oracle: specification.
    #[test]
    fn the_most_recent_job_leaves_the_list_and_runs_on() {
        let mut children = Children::new();
        let ran = children.shell.ran(
            "command sleep infinity &; set p $last_pid; disown; echo $status; jobs; echo $status; \
             kill -0 $p; and echo runs on; kill $p",
        );
        assert_eq!(
            (ran.output.as_str(), ran.errors.as_str()),
            ("0\n1\nruns on\n", "")
        );
        children.done();
    }

    /// Verifies: REQ-SHELL-221. Technique: partition. Oracle: specification.
    #[test]
    fn a_stopped_job_is_told_to_continue_and_a_warning_said() {
        let mut children = Children::new();
        let started = children.shell.ran(
            "status job-control full; command sleep infinity &; set p $last_pid; kill -STOP $p",
        );
        assert_eq!(started.errors, "");
        children.stopped("p");
        // SIGCONT continues the process as it is sent, before `kill` returns.
        let ran = children.shell.ran(
            "disown; echo $status; string match -q '*T*' (command ps -o stat= -p $p); \
             or echo continued; kill $p",
        );
        assert_eq!(ran.output, "0\ncontinued\n");
        assert_eq!(
            ran.errors,
            "disown: job 1 ('command sleep infinity &') was stopped and has been signalled to continue.\n"
        );
        children.done();
    }

    /// Verifies: REQ-SHELL-221. Technique: partition. Oracle: specification.
    #[test]
    fn a_stopped_job_without_a_group_of_its_own_is_said_but_stays_stopped() {
        // Without job control the job shares the Shell's process group,
        // which fish does not signal; the warning is said all the same.
        let mut children = Children::new();
        let started = children.shell.ran(
            "status job-control none; command sleep infinity &; set p $last_pid; kill -STOP $p",
        );
        assert_eq!(started.errors, "");
        children.stopped("p");
        let ran = children.shell.ran(
            "disown; echo $status; string match -q '*T*' (command ps -o stat= -p $p); \
             and echo stopped; kill -KILL $p",
        );
        assert_eq!(ran.output, "0\nstopped\n");
        assert_eq!(
            ran.errors,
            "disown: job 1 ('command sleep infinity &') was stopped and has been signalled to continue.\n"
        );
        children.done();
    }

    /// Verifies: REQ-SHELL-221. Technique: partition. Oracle: specification.
    #[test]
    fn a_job_disowned_already_is_left_as_it_is() {
        let mut children = Children::new();
        let ran = children
            .shell
            .ran("command sleep infinity &; set p $last_pid; disown $p | disown $p; echo $status; kill $p");
        assert_eq!((ran.output.as_str(), ran.errors.as_str()), ("0\n", ""));
        children.done();
    }

    /// Verifies: REQ-SHELL-221. Technique: partition. Oracle: specification.
    #[test]
    fn named_jobs_leave_the_list_once_each() {
        let mut children = Children::new();
        let ran = children.shell.ran(
            // `jobs -p` names the pipeline by its first process, `true`, which
            // may have ended; only the two sleeps, still running, are killed.
            "set -l IFS \\n; command true | command sleep infinity &; set p $last_pid; command sleep infinity &; \
             set q $last_pid; set all (jobs -p); disown $all $q 999999; echo $status; jobs; \
             echo $status; kill $p $q",
        );
        assert_eq!(ran.output, "0\n1\n");
        assert_eq!(ran.errors, "disown: Could not find job '999999'\n");
        children.done();
    }

    /// Verifies: REQ-SHELL-222, REQ-SHELL-424. Technique: partition. Oracle: specification.
    #[test]
    fn a_malformed_process_id_or_no_job_disowns_nothing() {
        let mut children = Children::new();
        let ran = children.shell.ran("disown; echo $status");
        assert_eq!(
            (ran.output.as_str(), ran.errors.as_str()),
            ("1\n", "disown: There are no suitable jobs\n")
        );
        let ran = children
            .shell
            .ran("command sleep infinity &; set p $last_pid; disown $p foo; echo $status; jobs -c; kill $p");
        assert_eq!(ran.output, "2\nsleep\n");
        assert_eq!(ran.errors, "disown: 'foo' is not a valid process ID\n");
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
            .ran("disown -h; echo $status; disown --bogus; echo $status");
        assert_eq!(
            ran.output,
            format!("{}0\n2\n", crate::builtins::page("disown").text)
        );
        assert!(
            ran.errors.starts_with("disown: --bogus: unknown option\n"),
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
            super::disown,
            &[],
        );
        assert_eq!((output.as_str(), errors.as_str(), status), ("", "", 2));
    }
}
