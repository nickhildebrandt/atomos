// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/wait.rs`; its names by atomos's rules,
//! its panics cut, its items documented and tests added.
//!
//! The `wait` builtin: waits for the Shell's background jobs to end, all of
//! them, those its arguments name by process ID or process name, or the first
//! of them (`doc_src/cmds/wait.rst`).

use super::prelude::*;
use crate::error_format;
use crate::proc::{Job, Pid, proc_wait_any};
use crate::signal::SigChecker;
use crate::wait_handle::WaitHandleRef;

/// Whether a job can be waited for: built, in the background and not
/// stopped.
fn can_wait_on_job(job: &Job) -> bool {
    job.is_constructed() && !job.is_foreground() && !job.is_stopped()
}

/// What an argument of `wait` names: a process ID, or a process's base name.
#[derive(Clone, Copy)]
enum WaitHandleQuery<'a> {
    Pid(Pid),
    ProcName(&'a wstr),
}

impl WaitHandleQuery<'_> {
    /// Whether the query names the process of `handle`.
    fn matches(self, handle: &WaitHandleRef) -> bool {
        match self {
            WaitHandleQuery::Pid(pid) => handle.pid() == pid,
            WaitHandleQuery::ProcName(name) => name == handle.base_name(),
        }
    }
}

/// Whether every character of `word` is an ASCII digit.
fn all_digits(word: &wstr) -> bool {
    word.chars().all(|c| c.is_ascii_digit())
}

/// Adds to `handles` the handles of the processes the query names: those
/// already reaped, and those of jobs that can be waited for. Whether any
/// process matched, of a job that can be waited for or not.
fn find_wait_handles(
    query: WaitHandleQuery<'_>,
    parser: &Parser,
    handles: &mut Vec<WaitHandleRef>,
) -> bool {
    // Has a job already completed?
    let reaped = parser.wait_handles();
    let before = handles.len();
    match query {
        WaitHandleQuery::Pid(pid) => handles.extend(reaped.get_by_pid(pid)),
        WaitHandleQuery::ProcName(_) => handles.extend(
            reaped
                .iter()
                .filter(|handle| query.matches(handle))
                .cloned(),
        ),
    }
    let mut matched = handles.len() > before;

    // Is there a running job match? A stopped job matches, but is not
    // waited for.
    for job in parser.jobs() {
        let provide_handle = can_wait_on_job(job);
        for process in &job.processes {
            let Some(handle) = process.make_wait_handle(job.internal_job_id) else {
                continue;
            };
            if query.matches(&handle) {
                matched = true;
                if provide_handle {
                    handles.push(handle);
                }
            }
        }
    }
    matched
}

/// The handles of every process that can be waited for: reaped, or of a job
/// that can be waited for.
fn get_all_wait_handles(parser: &Parser) -> Vec<WaitHandleRef> {
    let mut result = parser.wait_handles().get_list();
    for job in parser.jobs().iter().filter(|job| can_wait_on_job(job)) {
        result.extend(
            job.processes
                .iter()
                .filter_map(|process| process.make_wait_handle(job.internal_job_id)),
        );
    }
    result
}

/// Whether the wait is over: the first handle completed where `any` is set,
/// every one otherwise.
fn finished(handles: &[WaitHandleRef], any: bool) -> bool {
    if any {
        handles.iter().any(|handle| handle.is_completed())
    } else {
        handles.iter().all(|handle| handle.is_completed())
    }
}

/// Waits until the handles completed (the first of them where `any` is
/// set), then forgets those completed (only that first where `any` is set);
/// a SIGHUP, SIGINT or SIGTERM ends the wait early with status 130.
fn wait_for_completion(parser: &mut Parser, handles: &[WaitHandleRef], any: bool) -> BuiltinResult {
    if handles.is_empty() {
        return Ok(SUCCESS);
    }
    let mut interrupt = SigChecker::new_sighupintterm();
    while !finished(handles, any) {
        if interrupt.check() {
            return Err(128 + libc::SIGINT);
        }
        proc_wait_any(parser);
    }
    for handle in handles.iter().filter(|handle| handle.is_completed()) {
        parser.mut_wait_handles().remove(handle);
        if any {
            break;
        }
    }
    Ok(SUCCESS)
}

/// Runs `wait`: waits for every background job, or for the jobs of the
/// processes its arguments name, all of them or (`--any`) the first.
///
/// # Errors
///
/// `STATUS_INVALID_ARGS` for an unknown option or where no argument names a
/// process to wait for; 130 where a signal to end ended the wait.
pub fn wait(parser: &mut Parser, streams: &mut IoStreams, argv: &mut [&wstr]) -> BuiltinResult {
    let Some(&cmd) = argv.first() else {
        // Called with no arguments at all, not even its own name.
        return Err(STATUS_INVALID_ARGS);
    };
    let mut any = false;
    let mut print_help = false;

    let short_options: &wstr = L!("nh");
    let long_options: &[WOption] = &[
        wopt(L!("any"), ArgType::NoArgument, 'n'),
        wopt(L!("help"), ArgType::NoArgument, 'h'),
    ];

    let mut w = WGetopter::new(short_options, long_options, argv);
    while let Some(c) = w.next_opt() {
        match c {
            'n' => any = true,
            'h' => print_help = true,
            ';' => {
                builtin_unexpected_argument(parser, streams, cmd, w.argv[w.wopt_index - 1], false);
                return Err(STATUS_INVALID_ARGS);
            }
            // No option takes an argument: every other answer of the reader
            // is an option `wait` does not know.
            _ => {
                builtin_unknown_option(parser, streams, cmd, w.argv[w.wopt_index - 1], false);
                return Err(STATUS_INVALID_ARGS);
            }
        }
    }
    let optind = w.wopt_index;

    if print_help {
        builtin_print_help(parser, streams, cmd);
        return Ok(SUCCESS);
    }

    if optind == w.argv.len() {
        // No jobs specified.
        // Note this may succeed with an empty wait list.
        let handles = get_all_wait_handles(parser);
        return wait_for_completion(parser, &handles, any);
    }

    // Get the list of wait handles for our waiting.
    let mut handles: Vec<WaitHandleRef> = Vec::new();
    for item in &argv[optind..] {
        if all_digits(item) {
            let Ok(pid) = parse_pid(streams, cmd, item) else {
                continue;
            };
            if !find_wait_handles(WaitHandleQuery::Pid(pid), parser, &mut handles) {
                error_format!("Could not find a job with process ID '%d'", pid)
                    .cmd(cmd)
                    .finish(streams);
            }
        } else if !find_wait_handles(WaitHandleQuery::ProcName(item), parser, &mut handles) {
            error_format!("Could not find child processes with the name '%s'", item)
                .cmd(cmd)
                .finish(streams);
        }
    }
    if handles.is_empty() {
        return Err(STATUS_INVALID_ARGS);
    }
    wait_for_completion(parser, &handles, any)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use crate::builtins::tests::Children;
    use crate::topic_monitor::{self, Topic};

    mod waiting {
        use super::Children;

        /// Verifies: REQ-SHELL-215. Technique: partition. Oracle: specification.
        #[test]
        fn without_arguments_every_background_job_is_waited_for() {
            let mut children = Children::new();
            let ran = children.shell.ran(
                "sleep 0.2 &; sleep 0.3 &; command true &; wait; echo $status; jobs; echo $status",
            );
            assert_eq!(ran.output, "0\n1\n");
            children.done();
        }

        /// Verifies: REQ-SHELL-215. Technique: partition. Oracle: specification.
        #[test]
        fn a_process_id_waits_for_its_job_alone() {
            let mut children = Children::new();
            let ran = children.shell.ran(
                "sleep 0.2 &; set short $last_pid; command sleep infinity &; set long $last_pid; \
                 wait $short; echo $status; test (jobs -p) = $long; and echo long runs; \
                 kill $long",
            );
            assert_eq!(ran.output, "0\nlong runs\n");
            children.done();
        }

        /// Verifies: REQ-SHELL-215. Technique: partition. Oracle: specification.
        #[test]
        fn a_process_name_waits_for_the_jobs_of_that_name_alone() {
            let mut children = Children::new();
            let ran = children.shell.ran(
                "command sleep infinity &; set long $last_pid; \
                 for i in 1 2 3; command true &; command false &; end; \
                 wait true false; echo $status; test (jobs -p) = $long; and echo long runs; \
                 kill $long",
            );
            assert_eq!(ran.output, "0\nlong runs\n");
            children.done();
        }

        /// Verifies: REQ-SHELL-215. Technique: partition. Oracle: specification.
        #[test]
        fn any_returns_when_the_first_job_ends() {
            let mut children = Children::new();
            let ran = children.shell.ran(
                "command sleep infinity &; set long $last_pid; sleep 0.1 &; wait --any; echo $status; \
                 test (jobs -p) = $long; and echo long runs; kill $long",
            );
            assert_eq!(ran.output, "0\nlong runs\n");
            let ran = children
                .shell
                .ran("command true &; command true &; wait -n; echo $status");
            assert_eq!(ran.output, "0\n");
            children.done();
        }

        /// Verifies: REQ-SHELL-215. Technique: partition. Oracle: specification.
        #[test]
        fn a_job_reaped_before_the_wait_is_waited_for_at_once() {
            let mut children = Children::new();
            let ran = children
                .shell
                .ran("command false &; set p $last_pid; command true &; set q $last_pid");
            assert_eq!(ran.errors, "");
            children.ended("p");
            children.ended("q");
            // A program run in the foreground makes the Shell reap them.
            let ran = children.shell.ran(
                "command true; wait $p; echo $status; wait true; echo $status; \
                 command true &; set r $last_pid",
            );
            assert_eq!(ran.output, "0\n0\n");
            children.ended("r");
            let ran = children.shell.ran("command true; wait; echo $status");
            assert_eq!(ran.output, "0\n");
            children.done();
        }

        /// Verifies: REQ-SHELL-215. Technique: boundary. Oracle: specification.
        #[test]
        fn nothing_to_wait_for_succeeds_at_once() {
            let mut children = Children::new();
            let ran = children
                .shell
                .ran("wait; echo $status; wait -n; echo $status");
            assert_eq!(ran.output, "0\n0\n");
            children.done();
        }
    }

    mod refusals {
        use super::{Arc, AtomicBool, Children, Ordering, Topic, topic_monitor};

        /// Verifies: REQ-SHELL-216. Technique: partition. Oracle: specification.
        #[test]
        fn an_argument_that_names_no_job_is_said_and_fails_the_wait() {
            let mut children = Children::new();
            for (script, said) in [
                (
                    "wait 999999",
                    "wait: Could not find a job with process ID '999999'\n",
                ),
                (
                    "wait no-such-name",
                    "wait: Could not find child processes with the name 'no-such-name'\n",
                ),
                ("wait 0", "wait: '0' is not a valid process ID\n"),
            ] {
                let ran = children.shell.ran(&format!("{script}; echo $status"));
                assert_eq!(
                    (ran.output.as_str(), ran.errors.as_str()),
                    ("2\n", said),
                    "{script}"
                );
            }
            children.done();
        }

        /// Verifies: REQ-SHELL-216. Technique: partition. Oracle: specification.
        #[test]
        fn a_stopped_job_is_found_but_not_waited_for() {
            let mut children = Children::new();
            let started = children.shell.ran(
                "status job-control full; command sleep infinity &; set p $last_pid; kill -STOP $p",
            );
            assert_eq!(started.errors, "");
            children.stopped("p");
            let ran = children
                .shell
                .ran("wait $p; echo $status; wait sleep; echo $status; kill -CONT $p; kill $p");
            assert_eq!((ran.output.as_str(), ran.errors.as_str()), ("2\n2\n", ""));
            children.done();
        }

        /// Verifies: REQ-SHELL-421. Technique: fault-injection. Oracle: observation.
        #[test]
        fn an_interrupt_posted_to_the_shell_ends_the_wait_with_status_130() {
            // The topic the Shell's handlers of SIGHUP, SIGINT and SIGTERM
            // post; a real signal would leave the process's cancellation
            // set for the tests after.
            let mut children = Children::new();
            let started = children
                .shell
                .ran("command sleep infinity &; set -g long_sleep $last_pid");
            assert_eq!(started.status, 0);
            // Posted again and again until the wait has ended, so that one
            // post comes after the wait began whatever the threads' order.
            let ended = Arc::new(AtomicBool::new(false));
            let poster = {
                let ended = Arc::clone(&ended);
                std::thread::spawn(move || {
                    while !ended.load(Ordering::Acquire) {
                        topic_monitor::principal().post(Topic::SigHupIntTerm);
                        std::thread::yield_now();
                    }
                })
            };
            let ran = children.shell.ran("wait; echo $status");
            ended.store(true, Ordering::Release);
            poster.join().expect("the poster ends");
            children.shell.ran("kill $long_sleep; set -e -g long_sleep");
            assert_eq!(ran.output, "130\n");
            children.done();
        }

        /// Verifies: REQ-SHELL-223, REQ-SHELL-425, REQ-SHELL-476.
        /// Technique: partition. Oracle: specification.
        /// `-h` prints the builtin's page, compiled in from `doc_src`.
        #[test]
        fn help_prints_the_page_and_unknown_options_are_refused() {
            let mut children = Children::new();
            let ran = children.shell.ran(
                "wait -h; echo $status; wait --bogus; echo $status; wait --any=1; echo $status",
            );
            assert_eq!(
                ran.output,
                format!("{}0\n2\n2\n", crate::builtins::page("wait").text)
            );
            assert!(
                ran.errors.starts_with("wait: --bogus: unknown option\n"),
                "{}",
                ran.errors
            );
            assert!(
                ran.errors
                    .contains("wait: --any=1: option does not take an argument\n")
            );
            children.done();
        }
    }

    /// Verifies: REQ-SHELL-425. Technique: boundary. Oracle: specification.
    #[test]
    fn a_call_without_even_its_own_name_is_refused_with_status_2() {
        let (output, errors, status) = crate::builtins::tests::at_a_terminal(
            &mut crate::builtins::tests::Shell::new(),
            super::wait,
            &[],
        );
        assert_eq!((output.as_str(), errors.as_str(), status), ("", "", 2));
    }
}
