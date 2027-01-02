// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/function.rs`; split by concern without
//! `unwrap` or `panic!`, the message catalogue's look-up cut, the Shell's own
//! process ID read by std in place of nix, its names by atomos's rules and its
//! tests added.
//!
//! The `function` builtin: defines a function from its block, with its
//! named arguments, description, inherited variables, wrapped command and
//! event handlers (`doc_src/cmds/function.rst`). The parser calls it with
//! the block's node, which is why its signature is not a builtin's.

use std::sync::Arc;

use super::prelude::*;
use crate::ast::BlockStatement;
use crate::common::{valid_func_name, valid_var_name};
use crate::complete::complete_add_wrapper;
use crate::env::Environment as _;
use crate::env::is_read_only;
use crate::event::{self, EventDescription, EventHandler};
use crate::global_safety::RelaxedAtomicBool;
use crate::parse_execution::varname_error;
use crate::parse_tree::NodeRef;
use crate::parser_keywords::parser_keywords_is_reserved;
use crate::proc::{InternalJobId, Pid};
use crate::signal::RawSignal;
use crate::{error_format, error_text, function};

/// The name the command's messages carry.
const CMD: &wstr = L!("function");

/// What the options ask of the function.
struct Options {
    print_help: bool,
    shadow_scope: bool,
    description: WString,
    events: Vec<EventDescription>,
    named_arguments: Vec<WString>,
    inherit_vars: Vec<WString>,
    wrap_targets: Vec<WString>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            print_help: false,
            shadow_scope: true,
            description: WString::new(),
            events: Vec::new(),
            named_arguments: Vec::new(),
            inherit_vars: Vec::new(),
            wrap_targets: Vec::new(),
        }
    }
}

// This command is atypical in using the "-" (RETURN_IN_ORDER) option for flag parsing.
// This is needed due to the semantics of the -a/--argument-names flag.
const SHORT_OPTIONS: &wstr = L!("-a:d:e:hj:p:s:v:w:SV:");
#[rustfmt::skip]
const LONG_OPTIONS: &[WOption] = &[
    wopt(L!("description"), ArgType::RequiredArgument, 'd'),
    wopt(L!("on-signal"), ArgType::RequiredArgument, 's'),
    wopt(L!("on-job-exit"), ArgType::RequiredArgument, 'j'),
    wopt(L!("on-process-exit"), ArgType::RequiredArgument, 'p'),
    wopt(L!("on-variable"), ArgType::RequiredArgument, 'v'),
    wopt(L!("on-event"), ArgType::RequiredArgument, 'e'),
    wopt(L!("wraps"), ArgType::RequiredArgument, 'w'),
    wopt(L!("help"), ArgType::NoArgument, 'h'),
    wopt(L!("argument-names"), ArgType::RequiredArgument, 'a'),
    wopt(L!("no-scope-shadowing"), ArgType::NoArgument, 'S'),
    wopt(L!("inherit-variable"), ArgType::RequiredArgument, 'V'),
];

/// The internal job id of the job of `pid`, among the running jobs and the
/// finished ones; none where no job has it.
fn job_id_for_pid(pid: Pid, parser: &Parser) -> Option<InternalJobId> {
    if let Some(job) = parser.job_get_from_pid(pid) {
        Some(job.internal_job_id)
    } else {
        parser
            .wait_handles()
            .get_by_pid(pid)
            .map(|handle| handle.internal_job_id())
    }
}

/// Refuses `name` as a variable a function names: one that is no valid
/// name, and, unless `read_only_ok`, one that is read-only.
fn checked_variable_name(
    streams: &mut IoStreams,
    name: &wstr,
    read_only_ok: bool,
) -> Result<(), ErrorCode> {
    if !valid_var_name(name) {
        varname_error(CMD, name).finish(streams);
        return Err(STATUS_INVALID_ARGS);
    }
    if !read_only_ok && is_read_only(name) {
        error_format!("variable '%s' is read-only", name)
            .cmd(CMD)
            .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    }
    Ok(())
}

/// Adds `name` to the function's named arguments, once it is checked.
fn add_named_argument(
    streams: &mut IoStreams,
    opts: &mut Options,
    name: &wstr,
) -> Result<(), ErrorCode> {
    checked_variable_name(streams, name, false)?;
    opts.named_arguments.push(name.to_owned());
    Ok(())
}

/// The event of `--on-job-exit` (`job`) or `--on-process-exit` of `pid`.
fn exit_event(
    parser: &Parser,
    streams: &mut IoStreams,
    job: bool,
    pid: &wstr,
) -> Result<EventDescription, ErrorCode> {
    if job && pid == "caller" {
        let caller_id = if parser.scope().is_subshell {
            parser.scope().caller_id
        } else {
            InternalJobId::default()
        };
        if caller_id == InternalJobId::default() {
            error_text!("calling job for event handler not found")
                .cmd(CMD)
                .finish(streams);
            return Err(STATUS_INVALID_ARGS);
        }
        return Ok(EventDescription::CallerExit { caller_id });
    }
    if !job && pid == "%self" {
        // The Shell's own process ID, which `std::process::id` reads by
        // getpid(2): positive, so a `Pid`.
        let pid = Pid::new(std::process::id().cast_signed());
        return Ok(EventDescription::ProcessExit { pid: Some(pid) });
    }
    let pid = parse_pid_may_be_zero(streams, CMD, pid)?;
    if !job {
        return Ok(EventDescription::ProcessExit { pid });
    }
    // A job of pid 0, or of a pid with no job, is the job of id 0.
    let internal_job_id = pid
        .and_then(|pid| job_id_for_pid(pid, parser))
        .unwrap_or_default();
    Ok(EventDescription::JobExit {
        pid,
        internal_job_id,
    })
}

/// The event of `--on-signal`: the signal `name` names.
fn signal_event(streams: &mut IoStreams, name: &wstr) -> Result<EventDescription, ErrorCode> {
    let Ok(signal) = RawSignal::read(name) else {
        error_format!("Unknown signal '%s'", name)
            .cmd(CMD)
            .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    };
    Ok(EventDescription::Signal { signal })
}

/// The event of `--on-variable`: a change of the variable `name`.
fn variable_event(streams: &mut IoStreams, name: &wstr) -> Result<EventDescription, ErrorCode> {
    checked_variable_name(streams, name, true)?;
    Ok(EventDescription::Variable {
        name: name.to_owned(),
    })
}

/// Reads the options of `function` (its arguments after the name) into
/// `opts`.
fn parse_cmd_opts(
    opts: &mut Options,
    argv: &mut [&wstr],
    parser: &Parser,
    streams: &mut IoStreams,
) -> Result<(), ErrorCode> {
    let print_hints = false;
    let mut handling_named_arguments = false;
    let mut w = WGetopter::new(SHORT_OPTIONS, LONG_OPTIONS, argv);

    while let Some(opt) = w.next_opt() {
        // NON_OPTION_CHAR is returned when we reach a non-permuted non-option.
        if opt != 'a' && opt != NON_OPTION_CHAR {
            handling_named_arguments = false;
        }
        match (opt, w.woptarg) {
            (NON_OPTION_CHAR, Some(positional)) => {
                // A positional argument we got because we use RETURN_IN_ORDER.
                if !handling_named_arguments {
                    error_format!("%s: unexpected positional argument", positional)
                        .cmd(CMD)
                        .finish(streams);
                    return Err(STATUS_INVALID_ARGS);
                }
                add_named_argument(streams, opts, positional)?;
            }
            ('a', Some(name)) => {
                handling_named_arguments = true;
                add_named_argument(streams, opts, name)?;
            }
            ('d', Some(description)) => opts.description = description.to_owned(),
            ('s', Some(name)) => opts.events.push(signal_event(streams, name)?),
            ('v', Some(name)) => opts.events.push(variable_event(streams, name)?),
            ('e', Some(name)) => opts.events.push(EventDescription::Generic {
                param: name.to_owned(),
            }),
            ('j' | 'p', Some(pid)) => {
                opts.events
                    .push(exit_event(parser, streams, opt == 'j', pid)?);
            }
            ('w', Some(target)) => opts.wrap_targets.push(target.to_owned()),
            ('V', Some(name)) => {
                checked_variable_name(streams, name, false)?;
                opts.inherit_vars.push(name.to_owned());
            }
            ('S', _) => opts.shadow_scope = false,
            ('h', _) => opts.print_help = true,
            (':', _) => {
                builtin_missing_argument(
                    parser,
                    streams,
                    CMD,
                    None,
                    argv[w.wopt_index - 1],
                    print_hints,
                );
                return Err(STATUS_INVALID_ARGS);
            }
            (';', _) => {
                builtin_unexpected_argument(
                    parser,
                    streams,
                    CMD,
                    argv[w.wopt_index - 1],
                    print_hints,
                );
                return Err(STATUS_INVALID_ARGS);
            }
            // The reader answers every other option with '?', and gives each
            // option that takes an argument, and each positional argument,
            // its argument whenever it answers with it.
            _ => {
                builtin_unknown_option(parser, streams, CMD, argv[w.wopt_index - 1], print_hints);
                return Err(STATUS_INVALID_ARGS);
            }
        }
    }

    let optind = w.wopt_index;
    let rest = &argv[optind..];
    if let Some(first) = rest.first() {
        if opts.named_arguments.is_empty() {
            error_format!("%s: unexpected positional argument", first)
                .cmd(CMD)
                .finish(streams);
            return Err(STATUS_INVALID_ARGS);
        }
        // Remaining arguments are named arguments.
        for &name in rest {
            add_named_argument(streams, opts, name)?;
        }
    }
    Ok(())
}

/// The function's name, the first argument: present, valid and no
/// reserved word.
fn validated_function_name<'args>(
    argv: &[&'args wstr],
    streams: &mut IoStreams,
) -> Result<&'args wstr, ErrorCode> {
    let Some(&name) = argv.get(1) else {
        streams
            .error
            .append(&sprintf!("%s: function name required", CMD));
        return Err(STATUS_INVALID_ARGS);
    };
    if !valid_func_name(name) {
        error_format!("%s: invalid function name", name)
            .cmd(CMD)
            .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    }
    if parser_keywords_is_reserved(name) {
        error_format!("%s: cannot use reserved keyword as function name", name)
            .cmd(CMD)
            .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    }
    Ok(name)
}

/// The function's name and options, from the arguments of `function`
/// (`c_args`, the command left out), each refusal said on `streams`.
fn parsed(
    parser: &Parser,
    streams: &mut IoStreams,
    c_args: &[&wstr],
) -> Result<(WString, Options), ErrorCode> {
    // The option reader expects the command as the first argument.
    let mut args = vec![CMD];
    args.extend_from_slice(c_args);

    // A valid function name has to be the first argument.
    let function_name = validated_function_name(&args, streams)?.to_owned();

    let mut opts = Options::default();
    parse_cmd_opts(&mut opts, &mut args[1..], parser, streams)?;
    Ok((function_name, opts))
}

/// Defines a function, `function NAME [OPTIONS]` with its block `func_node`:
/// the function itself, completions for what it wraps, its event handlers,
/// and the handlers of a process or job that has already exited, run at
/// once. The parser calls it directly, not as a builtin.
///
/// # Errors
///
/// 2 for a name that is missing, invalid or reserved, an unknown option, a
/// missing or unexpected argument of an option, a positional argument
/// beside no named argument, an unknown signal, an invalid or read-only
/// variable, an invalid process ID, or `--on-job-exit caller` outside a
/// command substitution.
pub fn function(
    parser: &mut Parser,
    streams: &mut IoStreams,
    c_args: &mut [&wstr],
    func_node: NodeRef<BlockStatement>,
) -> BuiltinResult {
    let (function_name, mut opts) = parsed(parser, streams, c_args)?;

    if opts.print_help {
        builtin_print_error_trailer(parser, streams.error, CMD);
        return Ok(SUCCESS);
    }

    // Extract the current filename.
    let definition_file = parser.current_filename();

    // Ensure inherit_vars is unique and then populate it.
    opts.inherit_vars.sort_unstable();
    opts.inherit_vars.dedup();

    let inherit_vars: Vec<(WString, Vec<WString>)> = opts
        .inherit_vars
        .into_iter()
        .filter_map(|name| {
            let values = parser.vars().get(&name)?.as_list().to_vec();
            Some((name, values))
        })
        .collect();

    // We have what we need to actually define the function.
    let props = function::FunctionProperties {
        func_node,
        named_arguments: opts.named_arguments,
        description: opts.description,
        inherit_vars: inherit_vars.into_boxed_slice(),
        shadow_scope: opts.shadow_scope,
        is_autoload: RelaxedAtomicBool::new(false),
        definition_file,
        copy_definition_lineno: None,
    };

    // Add the function itself.
    function::add(function_name.clone(), Arc::new(props));

    // Handle wrap targets by creating the appropriate completions.
    for target in opts.wrap_targets {
        complete_add_wrapper(function_name.clone(), target);
    }

    // Add any event handlers.
    for description in &opts.events {
        event::add_handler(EventHandler::new(
            description.clone(),
            Some(function_name.clone()),
        ));
    }

    // If there is an --on-process-exit or --on-job-exit event handler for some pid, and that
    // process has already exited, run it immediately (fish-shell issue 7210).
    for description in &opts.events {
        match *description {
            EventDescription::ProcessExit { pid: Some(pid) } => {
                let handle = parser.wait_handles().get_by_pid(pid);
                if let Some(status) = handle.and_then(|handle| handle.status()) {
                    event::fire(parser, event::Event::process_exit(pid, status));
                }
            }
            EventDescription::JobExit { pid: Some(pid), .. } => {
                let handle = parser.wait_handles().get_by_pid(pid);
                if let Some(handle) = handle.filter(|handle| handle.is_completed()) {
                    event::fire(
                        parser,
                        event::Event::job_exit(pid, handle.internal_job_id()),
                    );
                }
            }
            _ => (),
        }
    }

    Ok(SUCCESS)
}

#[cfg(test)]
pub(crate) mod tests {
    use crate::builtins::tests::{Shell, ran};

    /// Puts every signal's disposition back to the default when dropped,
    /// also where the test fails: a function that handles a signal installs
    /// the Shell's handler for it, for the rest of the process, and erasing
    /// the function does not take it back.
    pub(crate) struct DefaultSignals;

    impl Drop for DefaultSignals {
        fn drop(&mut self) {
            // Under the tests' lock, as each test's own Shell: `ran` has
            // given its Shell and the lock back by now, and a reset beside
            // another test's Shell takes SIGCHLD's handler from it, so that
            // its `wait` sleeps beside children that ended unseen.
            let _serial = crate::tests::prelude::serial();
            crate::signal::signal_reset_handlers();
        }
    }

    mod definitions {
        use super::ran;

        /// Verifies: REQ-SHELL-35. Technique: partition. Oracle: specification.
        #[test]
        fn named_arguments_take_the_arguments_in_order_beside_argv() {
            let ran = ran(
                "function g3_named --argument-names first second; echo $first $second $argv; end; \
                 g3_named 1 2 3; \
                 function g3_named_short -a one two three; echo $one $two (count $three); end; \
                 g3_named_short a b; \
                 function g3_argv -a argv; echo $argv; end; g3_argv 1 2 3; \
                 function g3_rest -a one -- two; echo $one $two; end; g3_rest x y; \
                 functions -e g3_named g3_named_short g3_argv g3_rest",
            );
            assert_eq!(ran.output, "1 2 1 2 3\na b 0\n1\nx y\n");
            assert_eq!(ran.status, 0);
        }

        /// Verifies: REQ-SHELL-35. Technique: partition. Oracle: specification.
        #[test]
        fn description_and_wraps_are_kept_with_the_function() {
            let ran = ran(
                "set -l IFS \\n\\ \\t; function g3_described -d 'says hi' --wraps echo; end; \
                 set -l g3_details (functions --details --verbose g3_described); echo $g3_details[5]; \
                 complete -c g3_described; complete -e -c g3_described; functions -e g3_described",
            );
            assert_eq!(ran.output, "says hi\ncomplete g3_described --wraps echo\n");
        }

        /// Verifies: REQ-SHELL-35. Technique: partition. Oracle: specification.
        #[test]
        fn inherited_variables_are_a_snapshot_of_the_definition_s_moment() {
            let ran = ran("set -g g3_snap before; \
                 function g3_snapper -V g3_snap -V g3_snap -V g3_unset_snap; \
                 echo $g3_snap (set -q g3_unset_snap; and echo set; or echo unset); end; \
                 set -g g3_snap after; g3_snapper; functions -e g3_snapper; set -e g3_snap");
            assert_eq!(ran.output, "before unset\n");
        }

        /// Verifies: REQ-SHELL-35. Technique: partition. Oracle: specification.
        #[test]
        fn no_scope_shadowing_shares_the_caller_s_variables() {
            let ran = ran("function g3_shared -S; set g3_seen $g3_local; end; \
                 function g3_shadowed; set g3_seen $g3_local; end; \
                 function g3_caller; set -l g3_local here; set -l g3_seen; \
                 g3_shared; echo \"shared:$g3_seen\"; set g3_seen; g3_shadowed; echo \"shadowed:$g3_seen\"; end; \
                 g3_caller; functions -e g3_shared g3_shadowed g3_caller");
            assert_eq!(ran.output, "shared:here\nshadowed:\n");
        }

        /// Verifies: REQ-SHELL-366. Technique: partition. Oracle: specification.
        #[test]
        fn help_defines_nothing_and_succeeds() {
            let ran = ran(
                "function g3_helped --help; end; echo $status; functions -q g3_helped; echo $status",
            );
            assert_eq!(ran.output, "0\n1\n");
        }
    }

    mod events {
        use super::{DefaultSignals, Shell, ran};
        use crate::builtins::tests::Children;
        use crate::prelude::*;
        use crate::proc::{Job, JobProperties, Pid};
        use crate::wait_handle::WaitHandle;

        /// Verifies: REQ-SHELL-37. Technique: partition. Oracle: specification.
        #[test]
        fn a_generic_event_and_a_variable_run_their_handlers() {
            let ran = ran(
                "function g3_on_event --on-event g3_happened; set -g g3_heard event $argv; end; \
                 function g3_on_variable -v g3_watched; set -ga g3_heard variable $argv; end; \
                 emit g3_happened now; set -g g3_watched 1; echo $g3_heard; \
                 functions -e g3_on_event g3_on_variable; set -e g3_heard g3_watched",
            );
            assert_eq!(ran.output, "event now variable VARIABLE SET g3_watched\n");
        }

        /// Verifies: REQ-SHELL-378. Technique: partition. Oracle: specification.
        #[test]
        fn a_signal_handler_is_listed_by_its_signal() {
            // Its handler, the Shell's, put back to the default once the test
            // ends, failed or not.
            let _default = DefaultSignals;
            let ran = ran("function g3_on_signal --on-signal SIGUSR2; end; \
                 functions --handlers-type signal | string match -e g3_on_signal; \
                 functions -e g3_on_signal");
            assert_eq!(ran.output, "SIGUSR2 g3_on_signal\n");
        }

        /// Verifies: REQ-SHELL-37. Technique: partition. Oracle: specification.
        #[test]
        fn a_job_exit_handler_of_a_running_job_runs_at_its_end() {
            let mut children = Children::new();
            let defined = children.shell.ran(
                "sleep 0.3 &; set g3_running $last_pid; \
                 function g3_on_running_job -j $g3_running; set -g g3_ended $argv[1]; end; \
                 echo $status (set -q g3_ended; and echo ran; or echo waits)",
            );
            children.ended("g3_running");
            // A program run in the foreground makes the Shell reap the job.
            let ended = children.shell.ran(
                "command true; echo $g3_ended; functions -e g3_on_running_job; \
                 set -e g3_ended g3_running",
            );
            children.done();
            assert_eq!(defined.output, "0 waits\n", "{}", defined.errors);
            assert_eq!(ended.output, "JOB_EXIT\n", "{}", ended.errors);
        }

        /// Verifies: REQ-SHELL-389. Technique: partition. Oracle: specification.
        #[test]
        fn exit_handlers_run_at_once_for_a_process_that_has_exited() {
            // A background process that has exited, as the Shell keeps it
            // once its job is reaped: a completed wait handle.
            let mut shell = Shell::new();
            let pid = 4_194_301;
            let job = Job::new(JobProperties::default(), WString::new());
            let handle = WaitHandle::new(
                Pid::new(pid),
                job.internal_job_id,
                WString::from_str("g3_exited"),
            );
            handle.set_status_and_complete(3);
            shell.parser().mut_wait_handles().add(handle);
            // One that still runs: its handlers wait for its end.
            let running = WaitHandle::new(
                Pid::new(pid + 2),
                job.internal_job_id,
                WString::from_str("g3_running"),
            );
            shell.parser().mut_wait_handles().add(running);
            let ran = shell.ran(&format!(
                "function g3_on_process --on-process-exit {pid}\n\
                 set -ga g3_ran process $argv[1] $argv[3]\nend\n\
                 function g3_on_job -j {pid}\nset -ga g3_ran job $argv[1]\nend\n\
                 function g3_on_other --on-process-exit 4194302\nset -ga g3_ran other\nend\n\
                 function g3_on_running -p 4194303 -j 4194303\nset -ga g3_ran running\nend\n\
                 echo $g3_ran; \
                 function g3_on_self -p %self; end; echo $status; \
                 function g3_on_self_named -p '%self'; end; echo $status; \
                 function g3_on_any --on-job-exit 0; end; echo $status; \
                 functions -e g3_on_process g3_on_job g3_on_other g3_on_running g3_on_self \
                 g3_on_self_named g3_on_any; set -e g3_ran"
            ));
            assert_eq!(ran.output, "process PROCESS_EXIT 3 job JOB_EXIT\n0\n0\n0\n");
        }

        /// Verifies: REQ-SHELL-37. Technique: partition. Oracle: specification.
        /// `%self` names the Shell's own process (`doc_src/cmds/function.rst`):
        /// the handler is registered for the end of the process getpid(2)
        /// answers the test with, as the definition the Shell writes back
        /// says: its whole `function` line, so that no longer number that
        /// begins with the process's own passes. `%self` is quoted, so that
        /// the builtin reads it, not the expander, which gives a bare
        /// `%self` as the process ID before the builtin is run.
        #[test]
        fn a_process_handler_of_self_is_registered_for_the_shell_s_own_process() {
            let ran = ran(
                "function g3_on_this -p '%self'; end; functions g3_on_this; \
                 functions -e g3_on_this",
            );
            let own = format!(
                "function g3_on_this --on-process-exit {}",
                std::process::id()
            );
            assert!(ran.output.lines().any(|line| line == own), "{}", ran.output);
        }

        /// Verifies: REQ-SHELL-37. Technique: partition. Oracle: specification.
        #[test]
        fn a_caller_handler_runs_when_its_command_substitution_s_job_ends() {
            let ran = ran(
                "echo (function g3_on_caller --on-job-exit caller; set -g g3_caller ended; \
                 functions -e g3_on_caller; end; echo inside); echo $g3_caller; set -e g3_caller",
            );
            assert_eq!(ran.output, "inside\nended\n");
        }
    }

    mod refusals {
        use super::{Shell, ran};
        use crate::builtins::function::parsed;
        use crate::io::{IoChain, IoStreams, OutputStream, StringOutputStream};
        use crate::prelude::*;

        /// Each refused definition: the script, the arguments `function`
        /// is given for it, and the first line of what it says.
        const REFUSED: [(&str, &[&str], &str); 17] = [
            (
                "function -a arg1 arg2 g3_x; end",
                &["-a", "arg1", "arg2", "g3_x"],
                "function: -a: invalid function name",
            ),
            (
                "function g3_x abc --argument-names def; end",
                &["g3_x", "abc", "--argument-names", "def"],
                "function: abc: unexpected positional argument",
            ),
            (
                "function g3_x -- arg; end",
                &["g3_x", "--", "arg"],
                "function: arg: unexpected positional argument",
            ),
            (
                "function test; end",
                &["test"],
                "function: test: cannot use reserved keyword as function name",
            ),
            (
                "function g3_x -p bar; end",
                &["g3_x", "-p", "bar"],
                "function: 'bar' is not a valid process ID",
            ),
            (
                "function g3_x -j -1; end",
                &["g3_x", "-j", "-1"],
                "function: '-1' is not a valid process ID",
            ),
            (
                "function g3_x --argument-names 'banana pajama'; end",
                &["g3_x", "--argument-names", "banana pajama"],
                "function: banana pajama: invalid variable name",
            ),
            (
                "function g3_x --argument-names status; end",
                &["g3_x", "--argument-names", "status"],
                "function: variable 'status' is read-only",
            ),
            (
                "function g3_x -a g3_y status; end",
                &["g3_x", "-a", "g3_y", "status"],
                "function: variable 'status' is read-only",
            ),
            (
                "function g3_x --inherit-variable status; end",
                &["g3_x", "--inherit-variable", "status"],
                "function: variable 'status' is read-only",
            ),
            (
                "function g3_x --on-variable 'a b'; end",
                &["g3_x", "--on-variable", "a b"],
                "function: a b: invalid variable name",
            ),
            (
                "function g3_x --on-signal SOME_SIG; end",
                &["g3_x", "--on-signal", "SOME_SIG"],
                "function: Unknown signal 'SOME_SIG'",
            ),
            (
                "function g3_x -j caller; end",
                &["g3_x", "-j", "caller"],
                "function: calling job for event handler not found",
            ),
            (
                "function g3_x --on-event; end",
                &["g3_x", "--on-event"],
                "function: --on-event: option requires an argument",
            ),
            (
                "function g3_x --no-scope-shadowing=x; end",
                &["g3_x", "--no-scope-shadowing=x"],
                "function: --no-scope-shadowing=x: option does not take an argument",
            ),
            (
                "function g3_x --g3-unknown; end",
                &["g3_x", "--g3-unknown"],
                "function: --g3-unknown: unknown option",
            ),
            ("function (); end", &[], "function: function name required"),
        ];

        /// Verifies: REQ-SHELL-36. Technique: decision-table. Oracle: specification.
        #[test]
        fn refused_definitions_fail_with_status_two_and_say_why() {
            for &(script, arguments, message) in &REFUSED {
                // The Shell defines nothing and sets the status ...
                let ran = ran(&format!(
                    "{script}; echo $status; functions -q g3_x; echo $status"
                ));
                assert_eq!(ran.output, "2\n1\n", "{script}");
                // ... and the parser reports the message itself, on the
                // process's standard error: it is read where `function`
                // writes it.
                let mut shell = Shell::new();
                let owned: Vec<WString> =
                    arguments.iter().copied().map(WString::from_str).collect();
                let line: Vec<&wstr> = owned.iter().map(WString::as_utfstr).collect();
                let mut out = OutputStream::Null;
                let mut errors = OutputStream::String(StringOutputStream::new());
                let chain = IoChain::new();
                let refused = {
                    let mut streams = IoStreams::new(&mut out, &mut errors, &chain);
                    parsed(shell.parser(), &mut streams, &line).err()
                };
                let said = errors.contents().to_string();
                assert_eq!(refused, Some(2), "{script}");
                assert!(
                    said.lines()
                        .next()
                        .is_some_and(|line| line.starts_with(message)),
                    "{script}: {said}"
                );
            }
        }
    }
}
