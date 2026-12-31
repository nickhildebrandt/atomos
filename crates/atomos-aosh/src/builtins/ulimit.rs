// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/ulimit.rs`; other platforms' limits cut,
//! its limits a table of the kernel's resources, the soft word's reading
//! mended, its names by atomos's rules and tests added.
//!
//! The `ulimit` builtin: reads and sets the resource limits of the Shell
//! and of what it starts (`doc_src/cmds/ulimit.rst`). Each limit is one of
//! the kernel's resources as nix names them, so no number is ever taken for
//! a resource the kernel does not know.

use std::cmp::Ordering;

use atomos_aosh_fallback::{fish_wcswidth, wcscasecmp};
use atomos_aosh_widestring::str2wcstring;
use libc::{RLIM_INFINITY, rlim_t};
use nix::errno::Errno;
use nix::sys::resource::Resource;

use super::prelude::*;
use crate::{builtins::Error, error_format, error_text, wutil::perror_nix};

/// The word that stands for no limit, read and written.
const UNLIMITED: &wstr = L!("unlimited");

/// A resource limit `ulimit` reads and sets: the switch that names it, what
/// it limits, the kernel's resource, and the factor its values are said in
/// (1024 for a size said in kB, 1 for a count or a time).
struct Limit {
    switch: char,
    description: &'static wstr,
    resource: Resource,
    multiplier: rlim_t,
}

/// The limits Linux has, in the order `ulimit --all` lists them. The
/// switches of the limits it lacks (`-b`, `-w`, `-K`, `-P`, `-T`) name
/// none of them.
const LIMITS: [Limit; 15] = [
    Limit {
        switch: 'c',
        description: L!("Maximum size of core files created"),
        resource: Resource::RLIMIT_CORE,
        multiplier: 1024,
    },
    Limit {
        switch: 'd',
        description: L!("Maximum size of a process's data segment"),
        resource: Resource::RLIMIT_DATA,
        multiplier: 1024,
    },
    Limit {
        switch: 'e',
        description: L!("Control of maximum nice priority"),
        resource: Resource::RLIMIT_NICE,
        multiplier: 1,
    },
    Limit {
        switch: 'f',
        description: L!("Maximum size of files created by the shell"),
        resource: Resource::RLIMIT_FSIZE,
        multiplier: 1024,
    },
    Limit {
        switch: 'i',
        description: L!("Maximum number of pending signals"),
        resource: Resource::RLIMIT_SIGPENDING,
        multiplier: 1,
    },
    Limit {
        switch: 'l',
        description: L!("Maximum size that may be locked into memory"),
        resource: Resource::RLIMIT_MEMLOCK,
        multiplier: 1024,
    },
    Limit {
        switch: 'm',
        description: L!("Maximum resident set size"),
        resource: Resource::RLIMIT_RSS,
        multiplier: 1024,
    },
    Limit {
        switch: 'n',
        description: L!("Maximum number of open file descriptors"),
        resource: Resource::RLIMIT_NOFILE,
        multiplier: 1,
    },
    Limit {
        switch: 'q',
        description: L!("Maximum bytes in POSIX message queues"),
        resource: Resource::RLIMIT_MSGQUEUE,
        multiplier: 1024,
    },
    Limit {
        switch: 'r',
        description: L!("Maximum realtime scheduling priority"),
        resource: Resource::RLIMIT_RTPRIO,
        multiplier: 1,
    },
    Limit {
        switch: 's',
        description: L!("Maximum stack size"),
        resource: Resource::RLIMIT_STACK,
        multiplier: 1024,
    },
    Limit {
        switch: 't',
        description: L!("Maximum amount of CPU time in seconds"),
        resource: Resource::RLIMIT_CPU,
        multiplier: 1,
    },
    Limit {
        switch: 'u',
        description: L!("Maximum number of processes available to current user"),
        resource: Resource::RLIMIT_NPROC,
        multiplier: 1,
    },
    Limit {
        switch: 'v',
        description: L!("Maximum amount of virtual memory available to each process"),
        resource: Resource::RLIMIT_AS,
        multiplier: 1024,
    },
    Limit {
        switch: 'y',
        description: L!("Maximum contiguous realtime CPU time"),
        resource: Resource::RLIMIT_RTTIME,
        multiplier: 1,
    },
];

/// The limit a switch names, or none where Linux lacks it.
fn limit_of(switch: char) -> Option<&'static Limit> {
    LIMITS.iter().find(|limit| limit.switch == switch)
}

/// How `ulimit` reads and writes a limit: the kernel's calls, or a test's
/// stand-ins where it injects a fault.
#[derive(Clone, Copy)]
struct Calls {
    read: fn(Resource) -> Result<(rlim_t, rlim_t), Errno>,
    write: fn(Resource, rlim_t, rlim_t) -> Result<(), Errno>,
}

/// getrlimit(2) and setrlimit(2), as nix makes them.
const KERNEL: Calls = Calls {
    read: nix::sys::resource::getrlimit,
    write: nix::sys::resource::setrlimit,
};

/// The soft and the hard value of `limit`, or none where the kernel did
/// not say them (the failure said on standard error).
fn read(calls: Calls, limit: &Limit) -> Option<(rlim_t, rlim_t)> {
    (calls.read)(limit.resource)
        .map_err(|error| perror_nix("getrlimit", error))
        .ok()
}

/// The hard value of `limit` where `hard` is set, else its soft value.
fn current(calls: Calls, limit: &Limit, hard: bool) -> Option<rlim_t> {
    let (soft_value, hard_value) = read(calls, limit)?;
    Some(if hard { hard_value } else { soft_value })
}

/// A value of `limit` as it is said: `unlimited`, or the number in the
/// limit's unit.
fn value_in_unit(limit: &Limit, value: rlim_t) -> WString {
    if value == RLIM_INFINITY {
        UNLIMITED.to_owned()
    } else {
        sprintf!("%u", value / limit.multiplier)
    }
}

/// Prints the value of one limit, or `error` where it cannot be read.
fn print(calls: Calls, limit: &Limit, hard: bool, streams: &mut IoStreams) {
    let text = current(calls, limit, hard).map_or_else(
        || L!("error").to_owned(),
        |value| value_in_unit(limit, value),
    );
    streams.out.appendln(&text);
}

/// The unit a limit's line of `ulimit --all` names before its switch.
fn unit(limit: &Limit) -> &'static str {
    if limit.resource == Resource::RLIMIT_CPU {
        "(seconds, "
    } else if limit.multiplier == 1 {
        "("
    } else {
        "(kB, "
    }
}

/// Prints every limit the kernel says, a line each: its description, its
/// unit and switch, and its value.
fn print_all(calls: Calls, hard: bool, streams: &mut IoStreams) {
    let width = LIMITS
        .iter()
        .map(|limit| fish_wcswidth(limit.description).unwrap_or_default())
        .max()
        .unwrap_or_default();
    for limit in &LIMITS {
        let Some(value) = current(calls, limit, hard) else {
            continue;
        };
        streams.out.append(&sprintf!(
            "%-*s %10s-%c) ",
            width,
            limit.description,
            unit(limit),
            limit.switch,
        ));
        streams.out.appendln(&value_in_unit(limit, value));
    }
}

/// Which of a limit's two values a change sets.
#[derive(Clone, Copy)]
struct Sides {
    hard: bool,
    soft: bool,
}

/// Sets `limit` to `value` (in the kernel's units, the factor already
/// applied), its hard value, its soft one or both; a soft value above the
/// hard one is set to the hard one.
fn set(
    calls: Calls,
    limit: &Limit,
    sides: Sides,
    value: rlim_t,
    streams: &mut IoStreams,
) -> BuiltinResult {
    let Some((mut soft_value, mut hard_value)) = read(calls, limit) else {
        return Err(STATUS_CMD_ERROR);
    };
    if sides.hard {
        hard_value = value;
    }
    if sides.soft {
        soft_value = value;
        // Do not attempt to set the soft limit higher than the hard limit.
        if (value > hard_value || value == RLIM_INFINITY) && hard_value != RLIM_INFINITY {
            soft_value = hard_value;
        }
    }
    match (calls.write)(limit.resource, soft_value, hard_value) {
        Ok(()) => Ok(SUCCESS),
        Err(Errno::EPERM) => {
            error_format!(
                "Permission denied when changing resource of type '%s'",
                limit.description
            )
            .cmd(L!("ulimit"))
            .finish(streams);
            Err(STATUS_CMD_ERROR)
        }
        Err(error) => {
            Error::new(str2wcstring(error.desc()))
                .cmd(L!("ulimit"))
                .finish(streams);
            Err(STATUS_CMD_ERROR)
        }
    }
}

/// What `ulimit`'s options asked.
struct Options {
    /// The limit chosen, or none where its switch names a limit Linux lacks.
    what: Option<&'static Limit>,
    report_all: bool,
    sides: Sides,
}

const SHORT_OPTIONS: &wstr = L!("HSabcdefilmnqrstuvwyKPTh");

const LONG_OPTIONS: &[WOption] = &[
    wopt(L!("all"), ArgType::NoArgument, 'a'),
    wopt(L!("hard"), ArgType::NoArgument, 'H'),
    wopt(L!("soft"), ArgType::NoArgument, 'S'),
    wopt(L!("socket-buffers"), ArgType::NoArgument, 'b'),
    wopt(L!("core-size"), ArgType::NoArgument, 'c'),
    wopt(L!("data-size"), ArgType::NoArgument, 'd'),
    wopt(L!("nice"), ArgType::NoArgument, 'e'),
    wopt(L!("file-size"), ArgType::NoArgument, 'f'),
    wopt(L!("pending-signals"), ArgType::NoArgument, 'i'),
    wopt(L!("lock-size"), ArgType::NoArgument, 'l'),
    wopt(L!("resident-set-size"), ArgType::NoArgument, 'm'),
    wopt(L!("file-descriptor-count"), ArgType::NoArgument, 'n'),
    wopt(L!("queue-size"), ArgType::NoArgument, 'q'),
    wopt(L!("realtime-priority"), ArgType::NoArgument, 'r'),
    wopt(L!("stack-size"), ArgType::NoArgument, 's'),
    wopt(L!("cpu-time"), ArgType::NoArgument, 't'),
    wopt(L!("process-count"), ArgType::NoArgument, 'u'),
    wopt(L!("virtual-memory-size"), ArgType::NoArgument, 'v'),
    wopt(L!("swap-size"), ArgType::NoArgument, 'w'),
    wopt(L!("realtime-maxtime"), ArgType::NoArgument, 'y'),
    wopt(L!("kernel-queues"), ArgType::NoArgument, 'K'),
    wopt(L!("ptys"), ArgType::NoArgument, 'P'),
    wopt(L!("threads"), ArgType::NoArgument, 'T'),
    wopt(L!("help"), ArgType::NoArgument, 'h'),
];

/// Reads `ulimit`'s options: the options, and the index of the first
/// operand; `Ok(None)` where help was asked and printed.
fn options(
    cmd: &wstr,
    parser: &mut Parser,
    streams: &mut IoStreams,
    args: &mut [&wstr],
) -> Result<Option<(Options, usize)>, ErrorCode> {
    let mut opts = Options {
        what: limit_of('f'),
        report_all: false,
        sides: Sides {
            hard: false,
            soft: false,
        },
    };
    let mut w = WGetopter::new(SHORT_OPTIONS, LONG_OPTIONS, args);
    while let Some(switch) = w.next_opt() {
        match switch {
            'a' => opts.report_all = true,
            'H' => opts.sides.hard = true,
            'S' => opts.sides.soft = true,
            'h' => {
                builtin_print_help(parser, streams, cmd);
                return Ok(None);
            }
            ';' => {
                builtin_unexpected_argument(parser, streams, cmd, w.argv[w.wopt_index - 1], true);
                return Err(STATUS_INVALID_ARGS);
            }
            '?' => {
                builtin_unknown_option(parser, streams, cmd, w.argv[w.wopt_index - 1], true);
                return Err(STATUS_INVALID_ARGS);
            }
            // No option takes an argument, so the reader gives nothing but
            // the switches above and those of SHORT_OPTIONS that name a
            // limit, available on Linux or not.
            resource_switch => opts.what = limit_of(resource_switch),
        }
    }
    Ok(Some((opts, w.wopt_index)))
}

/// The value `word` asks for `limit`, in the kernel's units: `unlimited`,
/// the current `hard` or `soft` value, or a number in the limit's unit;
/// `Err` where it cannot be read (the refusal of a word said here).
fn new_value(
    calls: Calls,
    limit: &Limit,
    word: &wstr,
    parser: &Parser,
    streams: &mut IoStreams,
) -> Result<rlim_t, ErrorCode> {
    if wcscasecmp(word, UNLIMITED) == Ordering::Equal {
        return Ok(RLIM_INFINITY);
    }
    if wcscasecmp(word, L!("hard")) == Ordering::Equal {
        return current(calls, limit, true).ok_or(STATUS_CMD_ERROR);
    }
    if wcscasecmp(word, L!("soft")) == Ordering::Equal {
        return current(calls, limit, false).ok_or(STATUS_CMD_ERROR);
    }
    fish_wcstol(word)
        .ok()
        .and_then(|number| rlim_t::try_from(number).ok())
        .and_then(|number| number.checked_mul(limit.multiplier))
        .ok_or_else(|| {
            error_format!("Invalid limit '%s'", word)
                .cmd(L!("ulimit"))
                .full_trailer(parser)
                .finish(streams);
            STATUS_INVALID_ARGS
        })
}

/// Runs `ulimit`: prints a limit, every limit, or sets one.
///
/// # Errors
///
/// `STATUS_INVALID_ARGS` for an unknown option, a limit Linux lacks, more
/// than one value or a value that is no limit; `STATUS_CMD_ERROR` where the
/// kernel refused to read or to set the limit.
pub fn ulimit(parser: &mut Parser, streams: &mut IoStreams, args: &mut [&wstr]) -> BuiltinResult {
    run(KERNEL, parser, streams, args)
}

/// `ulimit` over the calls that read and write a limit.
fn run(
    calls: Calls,
    parser: &mut Parser,
    streams: &mut IoStreams,
    args: &mut [&wstr],
) -> BuiltinResult {
    let Some(&cmd) = args.first() else {
        // Called with no arguments at all, not even its own name.
        return Err(STATUS_INVALID_ARGS);
    };
    let Some((opts, optind)) = options(cmd, parser, streams, args)? else {
        return Ok(SUCCESS);
    };

    if opts.report_all {
        print_all(calls, opts.sides.hard, streams);
    }

    let Some(limit) = opts.what else {
        error_text!("Resource limit not available on this operating system")
            .cmd(cmd)
            .full_trailer(parser)
            .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    };

    let operands = &args[optind..];
    let [word] = operands else {
        if operands.is_empty() {
            print(calls, limit, opts.sides.hard, streams);
            return Ok(SUCCESS);
        }
        error_text!(Error::TOO_MANY_ARGUMENTS)
            .cmd(cmd)
            .full_trailer(parser)
            .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    };

    // Neither -H nor -S sets both.
    let sides = if opts.sides.hard || opts.sides.soft {
        opts.sides
    } else {
        Sides {
            hard: true,
            soft: true,
        }
    };
    let value = new_value(calls, limit, word, parser, streams)?;
    set(calls, limit, sides, value, streams)
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use libc::{RLIM_INFINITY, rlim_t};
    use nix::errno::Errno;
    use nix::sys::resource::Resource;

    use super::{Calls, KERNEL, run};
    use crate::builtins::tests::{Shell, at_a_terminal, ran};

    /// The soft and the hard value of a limit as the kernel shows them in
    /// `/proc/self/limits`, by the line's name: a channel `ulimit` does not
    /// read. `None` stands for `unlimited`.
    fn shown(name: &str) -> (Option<u64>, Option<u64>) {
        let limits = std::fs::read_to_string("/proc/self/limits").expect("the process's limits");
        let line = limits
            .lines()
            .find(|line| line.starts_with(name))
            .expect("the limit's line");
        let mut values = line[name.len()..]
            .split_whitespace()
            .map(|word| word.parse().ok());
        (values.next().flatten(), values.next().flatten())
    }

    /// A value as `ulimit` says it, by the documentation: `unlimited`, or
    /// the number in the limit's unit.
    fn in_unit(value: Option<u64>, unit: u64) -> String {
        value.map_or_else(
            || "unlimited".to_owned(),
            |value| (value / unit).to_string(),
        )
    }

    thread_local! {
        static WRITTEN: Cell<Option<(Resource, rlim_t, rlim_t)>> = const { Cell::new(None) };
    }

    /// A kernel whose every limit is 100 kB soft and 200 kB hard.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "the signature of getrlimit, which this kernel stands in for"
    )]
    fn read_known(_: Resource) -> Result<(rlim_t, rlim_t), Errno> {
        Ok((100 * 1024, 200 * 1024))
    }

    /// A kernel that cannot say a limit.
    fn read_refused(_: Resource) -> Result<(rlim_t, rlim_t), Errno> {
        Err(Errno::EIO)
    }

    /// A kernel that takes every change, which the test reads back.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "the signature of setrlimit, which this kernel stands in for"
    )]
    fn write_kept(resource: Resource, soft: rlim_t, hard: rlim_t) -> Result<(), Errno> {
        WRITTEN.set(Some((resource, soft, hard)));
        Ok(())
    }

    /// A kernel that refuses a change as not permitted.
    fn write_denied(_: Resource, _: rlim_t, _: rlim_t) -> Result<(), Errno> {
        Err(Errno::EPERM)
    }

    const KNOWN: Calls = Calls {
        read: read_known,
        write: write_kept,
    };

    /// Runs `ulimit` with `args` over `calls`: its output, its errors and
    /// its status.
    fn ulimit_over(calls: Calls, args: &[&str]) -> (String, String, i32) {
        at_a_terminal(
            &mut Shell::new(),
            |parser, streams, argv| run(calls, parser, streams, argv),
            args,
        )
    }

    mod reading {
        use super::{Shell, in_unit, shown};

        /// Verifies: REQ-SHELL-202. Technique: partition. Oracle: reference.
        #[test]
        fn a_limit_is_printed_soft_by_default_and_hard_with_the_hard_switch() {
            let mut shell = Shell::new();
            let (soft, hard) = shown("Max open files");
            let ran =
                shell.ran("ulimit -n; ulimit -S -n; ulimit -H -n; ulimit --file-descriptor-count");
            let expected = [soft, soft, hard, soft]
                .map(|value| in_unit(value, 1) + "\n")
                .concat();
            assert_eq!((ran.output, ran.status), (expected, 0));
        }

        /// Verifies: REQ-SHELL-202. Technique: partition. Oracle: reference.
        #[test]
        fn sizes_are_said_in_kilobytes_and_the_file_size_is_the_default() {
            let mut shell = Shell::new();
            let (stack, _) = shown("Max stack size");
            let (file_size, _) = shown("Max file size");
            let ran = shell.ran("ulimit -s; ulimit");
            assert_eq!(
                ran.output,
                format!("{}\n{}\n", in_unit(stack, 1024), in_unit(file_size, 1024))
            );
        }
    }

    mod listing {
        use super::{Shell, in_unit, shown};

        /// Verifies: REQ-SHELL-205. Technique: partition. Oracle: reference.
        #[test]
        fn every_limit_linux_has_is_listed_with_its_unit_and_switch() {
            let mut shell = Shell::new();
            let ran = shell.ran("ulimit --all");
            let lines: Vec<&str> = ran.output.lines().collect();
            // The limits, then the default limit, the file size, as without --all.
            assert_eq!(lines.len(), 16, "{}", ran.output);
            let switches: String = lines[..15]
                .iter()
                .map(|line| {
                    line.split('-')
                        .next_back()
                        .expect("a switch")
                        .chars()
                        .next()
                        .expect("a letter")
                })
                .collect();
            assert_eq!(switches, "cdefilmnqrstuvy");
            let (soft, _) = shown("Max open files");
            let files = lines
                .iter()
                .find(|line| line.contains("(-n) "))
                .expect("the -n line");
            assert!(
                files.starts_with("Maximum number of open file descriptors"),
                "{files}"
            );
            assert!(
                files.ends_with(&format!("(-n) {}", in_unit(soft, 1))),
                "{files}"
            );
            assert!(ran.output.contains("(seconds, -t) "), "{}", ran.output);
            assert!(ran.output.contains("(kB, -c) "), "{}", ran.output);
            assert!(
                ran.output
                    .contains("Maximum size of a process's data segment")
            );
        }

        /// Verifies: REQ-SHELL-205. Technique: partition. Oracle: reference.
        #[test]
        fn the_list_with_the_hard_switch_shows_hard_values_then_the_chosen_limit() {
            let mut shell = Shell::new();
            let (_, hard) = shown("Max open files");
            let ran = shell.ran("ulimit -a -H -n");
            let lines: Vec<&str> = ran.output.lines().collect();
            assert_eq!(lines.len(), 16, "{}", ran.output);
            assert!(
                lines[7].ends_with(&format!("(-n) {}", in_unit(hard, 1))),
                "{}",
                lines[7]
            );
            assert_eq!(lines[15], in_unit(hard, 1));
        }
    }

    mod setting {
        use nix::sys::resource::Resource;

        use super::{KNOWN, RLIM_INFINITY, Shell, WRITTEN, in_unit, shown, ulimit_over};

        /// Verifies: REQ-SHELL-203. Technique: boundary. Oracle: reference.
        #[test]
        fn a_soft_limit_set_is_the_one_the_kernel_shows_and_is_set_back() {
            let mut shell = Shell::new();
            let (soft, hard) = shown("Max open files");
            let soft = soft.expect("a bounded soft limit of descriptors");
            let lower = soft - 1;
            let ran = shell.ran(&format!("ulimit -S -n {lower}; ulimit -n; ulimit -H -n"));
            let shown_then = shown("Max open files");
            let back = shell.ran(&format!("ulimit -S -n {soft}; ulimit -n"));
            assert_eq!(
                (ran.output, ran.status),
                (format!("{lower}\n{}\n", in_unit(hard, 1)), 0)
            );
            assert_eq!(shown_then, (Some(lower), hard));
            assert_eq!(back.output, format!("{soft}\n"));
        }

        /// Verifies: REQ-SHELL-203. Technique: decision-table. Oracle: specification.
        #[test]
        fn neither_switch_sets_both_values_and_each_switch_its_own() {
            for (args, expected) in [
                (&["ulimit", "-n", "50"][..], (50, 50)),
                (&["ulimit", "-S", "-n", "50"][..], (50, 200 * 1024)),
                (&["ulimit", "-H", "-n", "150000"][..], (100 * 1024, 150_000)),
                (&["ulimit", "-S", "-H", "-n", "50"][..], (50, 50)),
            ] {
                WRITTEN.set(None);
                let (_, errors, status) = ulimit_over(KNOWN, args);
                assert_eq!((errors.as_str(), status), ("", 0), "{args:?}");
                assert_eq!(
                    WRITTEN.get(),
                    Some((Resource::RLIMIT_NOFILE, expected.0, expected.1)),
                    "{args:?}"
                );
            }
        }

        /// Verifies: REQ-SHELL-203. Technique: boundary. Oracle: specification.
        #[test]
        fn a_soft_value_above_the_hard_one_is_set_to_the_hard_one() {
            for (args, expected) in [
                (
                    &["ulimit", "-S", "-n", "300000"][..],
                    (200 * 1024, 200 * 1024),
                ),
                (&["ulimit", "-S", "-n", "204800"][..], (204_800, 200 * 1024)),
                (
                    &["ulimit", "-S", "-n", "unlimited"][..],
                    (200 * 1024, 200 * 1024),
                ),
            ] {
                WRITTEN.set(None);
                ulimit_over(KNOWN, args);
                assert_eq!(
                    WRITTEN.get(),
                    Some((Resource::RLIMIT_NOFILE, expected.0, expected.1)),
                    "{args:?}"
                );
            }
        }

        /// Verifies: REQ-SHELL-203. Technique: partition. Oracle: specification.
        #[test]
        fn a_value_is_a_number_in_the_unit_or_unlimited_hard_or_soft_in_any_case() {
            for (args, expected) in [
                (
                    &["ulimit", "-c", "3"][..],
                    (Resource::RLIMIT_CORE, 3 * 1024, 3 * 1024),
                ),
                (&["ulimit", "-t", "3"][..], (Resource::RLIMIT_CPU, 3, 3)),
                (
                    &["ulimit", "-H", "-v", "UNLIMITED"][..],
                    (Resource::RLIMIT_AS, 100 * 1024, RLIM_INFINITY),
                ),
                (
                    &["ulimit", "-S", "-f", "Hard"][..],
                    (Resource::RLIMIT_FSIZE, 200 * 1024, 200 * 1024),
                ),
                (
                    &["ulimit", "-H", "-d", "soft"][..],
                    (Resource::RLIMIT_DATA, 100 * 1024, 100 * 1024),
                ),
                (
                    &["ulimit", "-e", "soft"][..],
                    (Resource::RLIMIT_NICE, 100 * 1024, 100 * 1024),
                ),
            ] {
                WRITTEN.set(None);
                let (_, errors, status) = ulimit_over(KNOWN, args);
                assert_eq!((errors.as_str(), status), ("", 0), "{args:?}");
                assert_eq!(WRITTEN.get(), Some(expected), "{args:?}");
            }
        }

        /// Verifies: REQ-SHELL-203. Technique: partition. Oracle: specification.
        #[test]
        fn every_switch_names_its_resource() {
            for (switch, resource) in [
                ("-c", Resource::RLIMIT_CORE),
                ("-d", Resource::RLIMIT_DATA),
                ("-e", Resource::RLIMIT_NICE),
                ("-f", Resource::RLIMIT_FSIZE),
                ("-i", Resource::RLIMIT_SIGPENDING),
                ("-l", Resource::RLIMIT_MEMLOCK),
                ("-m", Resource::RLIMIT_RSS),
                ("-n", Resource::RLIMIT_NOFILE),
                ("-q", Resource::RLIMIT_MSGQUEUE),
                ("-r", Resource::RLIMIT_RTPRIO),
                ("-s", Resource::RLIMIT_STACK),
                ("-t", Resource::RLIMIT_CPU),
                ("-u", Resource::RLIMIT_NPROC),
                ("-v", Resource::RLIMIT_AS),
                ("-y", Resource::RLIMIT_RTTIME),
            ] {
                WRITTEN.set(None);
                ulimit_over(KNOWN, &["ulimit", switch, "unlimited"]);
                assert_eq!(
                    WRITTEN.get().map(|(written, _, _)| written),
                    Some(resource),
                    "{switch}"
                );
            }
        }
    }

    mod refusals {
        use super::{
            Calls, KNOWN, Shell, WRITTEN, ran, read_known, read_refused, shown, ulimit_over,
            write_denied, write_kept,
        };

        /// Verifies: REQ-SHELL-204. Technique: partition. Oracle: specification.
        #[test]
        fn a_word_that_is_no_limit_is_refused_and_nothing_is_set() {
            for word in ["abc", "4352353252352352334", "-5", "1.5"] {
                WRITTEN.set(None);
                let (_, errors, status) = ulimit_over(KNOWN, &["ulimit", "-c", "--", word]);
                assert_eq!(status, 2, "{word}");
                assert!(
                    errors.starts_with(&format!("ulimit: Invalid limit '{word}'\n")),
                    "{errors}"
                );
                assert!(errors.contains("(Type 'ulimit --help' for related documentation)"));
                assert_eq!(WRITTEN.get(), None, "{word}");
            }
        }

        /// Verifies: REQ-SHELL-204. Technique: partition. Oracle: specification.
        #[test]
        fn more_than_one_value_is_refused() {
            let ran = ran("ulimit --core-size 0 1 2");
            assert_eq!(ran.status, 2);
            assert!(
                ran.errors.starts_with("ulimit: too many arguments\n"),
                "{}",
                ran.errors
            );
        }

        /// Verifies: REQ-SHELL-204. Technique: partition. Oracle: specification.
        #[test]
        fn a_limit_linux_lacks_is_refused_for_every_such_switch() {
            for switch in ["-b", "-w", "-K", "-P", "-T", "--threads"] {
                let ran = ran(&format!("ulimit {switch} 1024"));
                assert_eq!(ran.status, 2, "{switch}");
                assert!(
                    ran.errors.starts_with(
                        "ulimit: Resource limit not available on this operating system\n"
                    ),
                    "{}",
                    ran.errors
                );
            }
        }

        /// Verifies: REQ-SHELL-412. Technique: fault-injection. Oracle: observation.
        #[test]
        fn a_hard_value_below_the_soft_one_is_refused_by_the_kernel_and_said() {
            let mut shell = Shell::new();
            let before = shown("Max open files");
            let soft = before.0.expect("a bounded soft limit of descriptors");
            let ran = shell.ran(&format!("ulimit -H -n {}", soft - 1));
            assert_eq!(ran.status, 1);
            assert_eq!(ran.errors, "ulimit: Invalid argument\n");
            assert_eq!(shown("Max open files"), before);
        }

        /// Verifies: REQ-SHELL-412. Technique: fault-injection. Oracle: observation.
        #[test]
        fn a_change_the_kernel_does_not_permit_is_said_with_the_limit_s_description() {
            let denied = Calls {
                read: read_known,
                write: write_denied,
            };
            let (_, errors, status) = ulimit_over(denied, &["ulimit", "-n", "5"]);
            assert_eq!(
                (errors.as_str(), status),
                (
                    "ulimit: Permission denied when changing resource of type \
                     'Maximum number of open file descriptors'\n",
                    1
                )
            );
        }

        /// Verifies: REQ-SHELL-413. Technique: fault-injection. Oracle: observation.
        #[test]
        fn a_limit_the_kernel_cannot_say_is_printed_as_error_and_not_set() {
            let unread = Calls {
                read: read_refused,
                write: write_kept,
            };
            WRITTEN.set(None);
            for (args, expected) in [
                (&["ulimit", "-n"][..], ("error\n", 0)),
                (&["ulimit", "-a"][..], ("error\n", 0)),
                (&["ulimit", "-n", "5"][..], ("", 1)),
                (&["ulimit", "-n", "hard"][..], ("", 1)),
                (&["ulimit", "-n", "soft"][..], ("", 1)),
            ] {
                let (output, _, status) = ulimit_over(unread, args);
                assert_eq!((output.as_str(), status), expected, "{args:?}");
            }
            assert_eq!(WRITTEN.get(), None);
        }
    }

    mod options {
        use super::{KERNEL, ran, ulimit_over};

        /// Verifies: REQ-SHELL-223, REQ-SHELL-425, REQ-SHELL-476.
        /// Technique: partition. Oracle: specification.
        /// `-h` prints the builtin's page, compiled in from `doc_src`.
        #[test]
        fn help_prints_the_page_and_unknown_options_are_refused() {
            let ran = ran("ulimit -h; echo $status; ulimit --bogus; echo $status; \
                 ulimit --all=yes; echo $status");
            assert_eq!(
                ran.output,
                format!("{}0\n2\n2\n", crate::builtins::page("ulimit").text)
            );
            assert!(
                ran.errors.starts_with("ulimit: --bogus: unknown option\n"),
                "{}",
                ran.errors
            );
            assert!(
                ran.errors
                    .contains("ulimit: --all=yes: option does not take an argument\n"),
                "{}",
                ran.errors
            );
            let (_, _, status) = ulimit_over(KERNEL, &["ulimit", "-x"]);
            assert_eq!(status, 2);
        }
    }

    /// Verifies: REQ-SHELL-425. Technique: boundary. Oracle: specification.
    #[test]
    fn a_call_without_even_its_own_name_is_refused_with_status_2() {
        let (output, errors, status) = crate::builtins::tests::at_a_terminal(
            &mut crate::builtins::tests::Shell::new(),
            super::ulimit,
            &[],
        );
        assert_eq!((output.as_str(), errors.as_str(), status), ("", "", 2));
    }
}
