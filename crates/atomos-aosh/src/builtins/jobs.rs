// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/jobs.rs`; the processor share measured
//! over the time passed, split by concern without `unwrap`, the message
//! catalogue's look-up cut, its names by atomos's rules and its tests added.
//!
//! The `jobs` builtin: prints the jobs the Shell runs and their state, or
//! answers by its status alone whether there are any (`doc_src/cmds/jobs.rst`).

use std::num::NonZeroU32;

use atomos_aosh_common::{EscapeFlags, EscapeStringStyle, escape_string, timef};

use super::prelude::*;
use crate::error_format;
use crate::job_group::{JobId, MaybeJobId};
use crate::proc::{
    ClockTicks, HAVE_PROC_STAT, Job, ProcTimes, clock_ticks_to_seconds, proc_get_jiffies,
};

/// What `jobs` prints of each job.
#[derive(Clone, Copy, PartialEq)]
enum JobsPrintMode {
    /// A line of the job's number, group, processor use, state and command.
    Default,
    /// The process ID of each of the job's processes.
    PrintPid,
    /// The command name of each of the job's processes.
    PrintCommand,
    /// The job's process group ID.
    PrintGroup,
    /// Nothing: the status alone answers.
    PrintNothing,
}

/// The share of a processor a process used since `last` was taken: the
/// ticks it spent since, in seconds, over the seconds passed since; 0 where
/// no time passed or no tick was spent. It may exceed 1 on more than one
/// processor.
fn processor_share(last: ProcTimes, now: f64, jiffies: ClockTicks) -> f64 {
    let since = now - last.time;
    if since > 0.0 && jiffies > last.jiffies {
        clock_ticks_to_seconds(jiffies - last.jiffies) / since
    } else {
        0.0
    }
}

/// The share of a processor the job's external processes used since their
/// use was last taken (when the last command was run).
fn processor_use(job: &Job) -> f64 {
    job.external_procs()
        .filter_map(|process| {
            let pid = process.pid()?;
            Some(processor_share(
                process.last_times.get(),
                timef(),
                proc_get_jiffies(pid),
            ))
        })
        .sum()
}

/// The header of the table of jobs, with a column for the processor use
/// where the system tells it (`processor`).
fn header_line(processor: bool) -> &'static wstr {
    if processor {
        L!("Job\tGroup\tCPU\tState\tCommand\n")
    } else {
        L!("Job\tGroup\tState\tCommand\n")
    }
}

/// The processor column of a job's line: its `share` of the processor as a
/// whole percentage, or nothing where the system does not tell it.
fn processor_column(share: Option<f64>) -> WString {
    share.map_or_else(WString::new, |share| sprintf!("%.0f%%\t", 100.0 * share))
}

/// Prints `job` as `mode` asks, after the table's header where `header` is
/// set.
fn print_job(job: &Job, mode: JobsPrintMode, header: bool, streams: &mut IoStreams) {
    let pgid = match job.pgid() {
        Some(pgid) => pgid.to_string(),
        None => "-".to_owned(),
    };

    let mut out = WString::new();
    match mode {
        JobsPrintMode::PrintNothing => (),
        JobsPrintMode::Default => {
            if header {
                // Print table header before first job.
                out += header_line(*HAVE_PROC_STAT);
            }

            sprintf!(=> &mut out, "%d\t%s\t", job.job_id(), pgid);
            out += &processor_column(HAVE_PROC_STAT.then(|| processor_use(job)))[..];

            out += if job.is_stopped() {
                L!("stopped\t")
            } else {
                L!("running\t")
            };

            let command = escape_string(
                &job.command_str,
                EscapeStringStyle::Script(EscapeFlags {
                    no_printables: true,
                    ..Default::default()
                }),
            );
            out += &command[..];
            out += "\n";
            streams.out.append(&out);
        }
        JobsPrintMode::PrintGroup => {
            if header {
                out += L!("Group\n");
            }
            out += &sprintf!("%s\n", pgid)[..];
            streams.out.append(&out);
        }
        JobsPrintMode::PrintPid => {
            if header {
                out += L!("Process\n");
            }
            for pid in job.external_procs().filter_map(crate::proc::Process::pid) {
                out += &sprintf!("%d\n", pid)[..];
            }
            streams.out.append(&out);
        }
        JobsPrintMode::PrintCommand => {
            if header {
                out += L!("Command\n");
            }
            for process in &job.processes {
                out += &sprintf!("%s\n", process.argv0().unwrap_or(L!("")))[..];
            }
            streams.out.append(&out);
        }
    }
}

const SHORT_OPTIONS: &wstr = L!("cghlpq");
const LONG_OPTIONS: &[WOption] = &[
    wopt(L!("command"), ArgType::NoArgument, 'c'),
    wopt(L!("group"), ArgType::NoArgument, 'g'),
    wopt(L!("help"), ArgType::NoArgument, 'h'),
    wopt(L!("last"), ArgType::NoArgument, 'l'),
    wopt(L!("pid"), ArgType::NoArgument, 'p'),
    wopt(L!("quiet"), ArgType::NoArgument, 'q'),
    wopt(L!("query"), ArgType::NoArgument, 'q'),
];

/// The job a `%JOBID` names; a number below 0 or no number at all is
/// refused (`None`). `%0` names the first job of the parser's list
/// (`JobId::NONE` matches any): while `jobs` runs, its own job, not yet
/// built, so never a suitable one.
fn job_id_of(word: &wstr) -> Option<MaybeJobId> {
    let number = u32::try_from(fish_wcstoi(word).ok()?).ok()?;
    Some(NonZeroU32::new(number).map_or(JobId::NONE, |id| MaybeJobId(Some(JobId::new(id)))))
}

/// Prints the jobs `args` name, a `PID` or a `%JOBID` each, the header
/// omitted; refuses a malformed one and fails at the first that names no
/// job that runs.
fn print_named(
    parser: &Parser,
    streams: &mut IoStreams,
    cmd: &wstr,
    args: &[&wstr],
    mode: JobsPrintMode,
) -> BuiltinResult {
    for arg in args {
        let job = if arg.char_at(0) == '%' {
            let Some(job_id) = job_id_of(&arg[1..]) else {
                error_format!("'%s' is not a valid job ID", arg)
                    .cmd(cmd)
                    .finish(streams);
                return Err(STATUS_INVALID_ARGS);
            };
            parser.job_with_id(job_id)
        } else {
            let pid = parse_pid(streams, cmd, arg)?;
            parser.job_get_from_pid(pid)
        };

        let Some(job) = job.filter(|job| !job.is_completed() && job.is_constructed()) else {
            if mode != JobsPrintMode::PrintNothing {
                error_format!("No suitable job: %s", arg)
                    .cmd(cmd)
                    .finish(streams);
            }
            return Err(STATUS_CMD_ERROR);
        };
        print_job(&job, mode, false, streams);
    }
    Ok(SUCCESS)
}

/// Runs `jobs`: prints every job the Shell runs, the last one, or those
/// its arguments name.
///
/// # Errors
///
/// `STATUS_INVALID_ARGS` for an unknown option or a malformed job or
/// process ID; `STATUS_CMD_ERROR` where there is no job to print.
pub fn jobs(parser: &mut Parser, streams: &mut IoStreams, argv: &mut [&wstr]) -> BuiltinResult {
    let Some(&cmd) = argv.first() else {
        // Called with no arguments at all, not even its own name.
        return Err(STATUS_INVALID_ARGS);
    };
    let mut mode = JobsPrintMode::Default;
    let mut print_last = false;

    let mut w = WGetopter::new(SHORT_OPTIONS, LONG_OPTIONS, argv);
    while let Some(c) = w.next_opt() {
        match c {
            'p' => mode = JobsPrintMode::PrintPid,
            'q' => mode = JobsPrintMode::PrintNothing,
            'c' => mode = JobsPrintMode::PrintCommand,
            'g' => mode = JobsPrintMode::PrintGroup,
            'l' => print_last = true,
            'h' => {
                builtin_print_help(parser, streams, cmd);
                return Ok(SUCCESS);
            }
            ';' => {
                builtin_unexpected_argument(parser, streams, cmd, w.argv[w.wopt_index - 1], true);
                return Err(STATUS_INVALID_ARGS);
            }
            // No option takes an argument: every other answer of the reader
            // is an option `jobs` does not know.
            _ => {
                builtin_unknown_option(parser, streams, cmd, w.argv[w.wopt_index - 1], true);
                return Err(STATUS_INVALID_ARGS);
            }
        }
    }
    let optind = w.wopt_index;

    if print_last {
        // Ignore unconstructed jobs, i.e. ourself.
        let Some(job) = parser.jobs().iter().find(|job| job.is_visible()) else {
            return Err(STATUS_CMD_ERROR);
        };
        print_job(job, mode, !streams.out_is_redirected, streams);
        return Ok(SUCCESS);
    }

    if optind < argv.len() {
        return print_named(parser, streams, cmd, &argv[optind..], mode);
    }

    let mut found = false;
    for job in parser.jobs() {
        // Ignore unconstructed jobs, i.e. ourself.
        if job.is_visible() {
            print_job(job, mode, !found && !streams.out_is_redirected, streams);
            found = true;
        }
    }

    if !found {
        // Do not babble if not interactive.
        if !streams.out_is_redirected && mode != JobsPrintMode::PrintNothing {
            streams
                .out
                .appendln(&sprintf!("%s: There are no jobs", cmd));
        }
        return Err(STATUS_CMD_ERROR);
    }

    Ok(SUCCESS)
}

#[cfg(test)]
mod tests {
    use nix::unistd::{SysconfVar, sysconf};

    use super::{header_line, jobs, processor_column, processor_share};
    use crate::builtins::tests::{Children, at_a_terminal};
    use crate::proc::ProcTimes;

    /// `jobs` at a terminal (`at_a_terminal`).
    fn jobs_at_a_terminal(children: &mut Children, args: &[&str]) -> (String, String, i32) {
        at_a_terminal(&mut children.shell, jobs, args)
    }

    mod listing {
        use super::{Children, jobs_at_a_terminal};

        /// Verifies: REQ-SHELL-209. Technique: partition. Oracle: specification.
        #[test]
        fn each_background_job_is_a_line_of_number_group_processor_state_and_command() {
            let mut children = Children::new();
            let ran = children
                .shell
                .ran("command sleep infinity &; set p $last_pid; command sleep infinity &; set q $last_pid; jobs; echo $status");
            let lines: Vec<Vec<&str>> = ran
                .output
                .lines()
                .map(|line| line.split('\t').collect())
                .collect();
            assert_eq!(lines.len(), 3, "{}", ran.output);
            assert_eq!(lines[0][0], "2");
            assert_eq!(lines[1][0], "1");
            for line in &lines[..2] {
                assert_eq!(line.len(), 5, "{line:?}");
                assert_eq!(line[1], "-", "no group without job control");
                assert!(line[2].ends_with('%'), "{line:?}");
                assert_eq!(&line[3..], ["running", "command sleep infinity &"]);
            }
            assert_eq!(lines[2], ["0"]);
            children.shell.ran("kill $p $q");
            children.done();
        }

        /// Verifies: REQ-SHELL-418. Technique: partition. Oracle: specification.
        #[test]
        fn the_header_stands_above_the_jobs_only_at_a_terminal() {
            let mut children = Children::new();
            children
                .shell
                .ran("command sleep infinity &; set p $last_pid");
            let (output, _, status) = jobs_at_a_terminal(&mut children, &["jobs"]);
            assert!(
                output.starts_with("Job\tGroup\tCPU\tState\tCommand\n1\t-\t"),
                "{output}"
            );
            assert_eq!(status, 0);
            for (switch, header) in [
                ("-p", "Process\n"),
                ("-c", "Command\nsleep\n"),
                ("-g", "Group\n-\n"),
            ] {
                let (output, _, _) = jobs_at_a_terminal(&mut children, &["jobs", switch]);
                assert!(output.starts_with(header), "{switch}: {output}");
            }
            let (output, _, _) = jobs_at_a_terminal(&mut children, &["jobs", "--last"]);
            assert!(output.starts_with("Job\t"), "{output}");
            children.shell.ran("kill $p");
            children.done();
            let mut children = Children::new();
            let (output, _, status) = jobs_at_a_terminal(&mut children, &["jobs"]);
            assert_eq!((output.as_str(), status), ("jobs: There are no jobs\n", 1));
            children.done();
        }

        /// Verifies: REQ-SHELL-419. Technique: partition. Oracle: specification.
        #[test]
        fn pid_command_group_and_query_print_their_part_alone() {
            let mut children = Children::new();
            let ran = children.shell.ran(
                "status job-control full; command sleep infinity &; set p $last_pid; \
                 test (jobs -p) = $p; and echo pid; \
                 test (jobs -g) = $p; and echo group; \
                 jobs --command; jobs -q; echo $status; kill $p",
            );
            assert_eq!(ran.output, "pid\ngroup\nsleep\n0\n");
            children.done();
        }

        /// Verifies: REQ-SHELL-420. Technique: partition. Oracle: specification.
        #[test]
        fn without_jobs_the_status_is_one_and_nothing_is_said_off_a_terminal() {
            let mut children = Children::new();
            let ran = children
                .shell
                .ran("jobs; echo $status; jobs -q; echo $status; jobs -l; echo $status");
            assert_eq!(
                (ran.output.as_str(), ran.errors.as_str()),
                ("1\n1\n1\n", "")
            );
            let (output, _, status) = jobs_at_a_terminal(&mut children, &["jobs", "-q"]);
            assert_eq!((output.as_str(), status), ("", 1));
            children.done();
        }

        /// Verifies: REQ-SHELL-209. Technique: partition. Oracle: specification.
        #[test]
        fn a_command_is_printed_with_its_new_lines_escaped() {
            let mut children = Children::new();
            let ran = children
                .shell
                .ran("command sleep \\\ninfinity &; jobs; kill $last_pid");
            assert!(
                ran.output.ends_with("\tcommand sleep \\\\\\ninfinity &\n"),
                "{:?}",
                ran.output
            );
            children.done();
        }

        /// Verifies: REQ-SHELL-419. Technique: partition. Oracle: specification.
        #[test]
        fn last_prints_the_most_recent_job_alone() {
            let mut children = Children::new();
            let ran = children.shell.ran(
                "command sleep infinity &; set p $last_pid; command sleep infinity &; jobs -l -c; jobs --last; kill $p $last_pid",
            );
            assert_eq!(ran.output.lines().next(), Some("sleep"));
            assert!(
                ran.output
                    .lines()
                    .nth(1)
                    .is_some_and(|line| line.starts_with("2\t")),
                "{}",
                ran.output
            );
            assert_eq!(ran.output.lines().count(), 2);
            children.done();
        }
    }

    mod naming {
        use super::Children;

        /// Verifies: REQ-SHELL-210. Technique: partition. Oracle: specification.
        #[test]
        fn a_process_id_or_job_number_prints_that_job_alone() {
            let mut children = Children::new();
            let ran = children.shell.ran(
                "command sleep infinity &; set p $last_pid; command sleep infinity &; \
                 jobs -c $p; jobs -c %2; jobs -c $p %1; echo $status; kill $p $last_pid",
            );
            assert_eq!(ran.output, "sleep\nsleep\nsleep\nsleep\n0\n");
            children.done();
        }

        /// Verifies: REQ-SHELL-210. Technique: partition. Oracle: specification.
        #[test]
        fn a_malformed_or_unknown_job_is_refused() {
            let mut children = Children::new();
            for (script, expected, said) in [
                ("jobs 1", "1\n", "jobs: No suitable job: 1\n"),
                ("jobs %3", "1\n", "jobs: No suitable job: %3\n"),
                // `%0` names the first job of the list: `jobs` itself, not yet built.
                ("jobs %0", "1\n", "jobs: No suitable job: %0\n"),
                ("jobs -q 1", "1\n", ""),
                ("jobs foo", "2\n", "jobs: 'foo' is not a valid process ID\n"),
                (
                    "jobs -q foo",
                    "2\n",
                    "jobs: 'foo' is not a valid process ID\n",
                ),
                ("jobs %x", "2\n", "jobs: '%x' is not a valid job ID\n"),
                ("jobs %-1", "2\n", "jobs: '%-1' is not a valid job ID\n"),
            ] {
                let ran = children.shell.ran(&format!("{script}; echo $status"));
                assert_eq!(
                    (ran.output.as_str(), ran.errors.as_str()),
                    (expected, said),
                    "{script}"
                );
            }
            children.done();
        }
    }

    mod processor {
        use super::{
            ProcTimes, SysconfVar, header_line, processor_column, processor_share, sysconf,
        };

        /// Verifies: REQ-SHELL-418. Technique: partition. Oracle: specification.
        #[test]
        fn the_processor_column_is_left_out_where_the_system_does_not_tell_it() {
            assert_eq!(
                header_line(true).to_string(),
                "Job\tGroup\tCPU\tState\tCommand\n"
            );
            assert_eq!(
                header_line(false).to_string(),
                "Job\tGroup\tState\tCommand\n"
            );
            assert_eq!(processor_column(Some(0.256)).to_string(), "26%\t");
            assert_eq!(processor_column(None).to_string(), "");
        }

        /// Verifies: REQ-SHELL-211. Technique: boundary. Oracle: specification.
        #[test]
        fn the_share_is_the_ticks_spent_over_the_time_passed_since_the_last_command() {
            let ticks_per_second = sysconf(SysconfVar::CLK_TCK)
                .expect("sysconf")
                .expect("clock ticks per second");
            let ticks = u64::try_from(ticks_per_second).expect("a positive count");
            let last = ProcTimes {
                time: 1000.0,
                jiffies: 50,
            };
            // Half a second of processor over two seconds: a quarter.
            let share = processor_share(last, 1002.0, 50 + ticks / 2);
            assert!((share - 0.25).abs() < 1e-9, "{share}");
            // Four seconds of processor over two seconds, on several processors.
            let share = processor_share(last, 1002.0, 50 + 4 * ticks);
            assert!((share - 2.0).abs() < 1e-9, "{share}");
            assert_eq!(
                processor_share(last, 1000.0, 50 + ticks).to_bits(),
                0.0_f64.to_bits()
            );
            assert_eq!(
                processor_share(last, 999.0, 50 + ticks).to_bits(),
                0.0_f64.to_bits()
            );
            assert_eq!(
                processor_share(last, 1002.0, 50).to_bits(),
                0.0_f64.to_bits()
            );
            assert_eq!(
                processor_share(last, 1002.0, 40).to_bits(),
                0.0_f64.to_bits()
            );
        }
    }

    mod options {
        use super::Children;

        /// Verifies: REQ-SHELL-223, REQ-SHELL-425, REQ-SHELL-476.
        /// Technique: partition. Oracle: specification.
        /// `-h` prints the builtin's page, compiled in from `doc_src`.
        #[test]
        fn help_prints_the_page_and_unknown_options_are_refused() {
            let mut children = Children::new();
            let ran = children.shell.ran(
                "jobs -h; echo $status; jobs --bogus; echo $status; jobs --pid=3; echo $status",
            );
            assert_eq!(
                ran.output,
                format!("{}0\n2\n2\n", crate::builtins::page("jobs").text)
            );
            assert!(
                ran.errors.starts_with("jobs: --bogus: unknown option\n"),
                "{}",
                ran.errors
            );
            assert!(
                ran.errors
                    .contains("jobs: --pid=3: option does not take an argument\n")
            );
            children.done();
        }
    }

    /// Verifies: REQ-SHELL-425. Technique: boundary. Oracle: specification.
    #[test]
    fn a_call_without_even_its_own_name_is_refused_with_status_2() {
        let (output, errors, status) = crate::builtins::tests::at_a_terminal(
            &mut crate::builtins::tests::Shell::new(),
            super::jobs,
            &[],
        );
        assert_eq!((output.as_str(), errors.as_str(), status), ("", "", 2));
    }
}
