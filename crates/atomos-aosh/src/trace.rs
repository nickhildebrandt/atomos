// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/trace.rs`; its trace line made apart from its
//! writing, and its tests added.
//!
//! `$fish_trace`: while it is set, each command the Shell runs is written
//! to its log, its arguments escaped, on a line that begins with one `-`
//! per enclosing block and a `>`; while it is `all`, also the commands of
//! the Shell's own functions that otherwise keep tracing off (the prompt's,
//! the key bindings').

use atomos_aosh_common::escape;

use crate::{
    flog::log_extra_to_flog_file, global_safety::RelaxedAtomicBool, parser::Parser, prelude::*,
};

/// Whether `$fish_trace` is set to anything.
static DO_TRACE: RelaxedAtomicBool = RelaxedAtomicBool::new(false);
/// Whether one of `$fish_trace`'s elements is `all`.
static DO_TRACE_ALL: RelaxedAtomicBool = RelaxedAtomicBool::new(false);

/// Takes `$fish_trace`'s new elements: tracing is on where there is one,
/// and traces everything where one is `all`.
pub fn trace_set_enabled(enable: impl IntoIterator<Item = WString>) {
    let mut any = false;
    let mut all = false;
    for element in enable {
        any = true;
        all |= element == "all";
    }
    DO_TRACE.store(any);
    DO_TRACE_ALL.store(all);
}

/// Whether the commands `parser` runs now are traced.
pub fn trace_enabled(parser: &Parser) -> bool {
    if DO_TRACE_ALL.load() {
        return true;
    }
    if parser.scope().suppress_fish_trace {
        return false;
    }
    DO_TRACE.load()
}

/// The trace line of `command` with `args`, run `depth` blocks deep: one
/// `-` for each block but the outermost, then `>`, the command and its
/// escaped arguments. Written whole, so that the log's other threads
/// cannot come between its parts.
fn trace_line<S: AsRef<wstr>>(depth: usize, command: &wstr, args: &[S]) -> WString {
    let mut trace_text = L!("-").repeat(depth.saturating_sub(1));
    trace_text.push('>');
    if !command.is_empty() {
        trace_text.push(' ');
        trace_text.push_utfstr(command);
    }
    for arg in args {
        trace_text.push(' ');
        trace_text.push_utfstr(&escape(arg.as_ref()));
    }
    trace_text.push('\n');
    trace_text
}

/// Writes the trace line of `command` with `args` to the log: a command
/// and its arguments, the first of which may be the command itself where
/// `command` is empty.
pub fn trace_argv<S: AsRef<wstr>>(parser: &Parser, command: &wstr, args: &[S]) {
    log_extra_to_flog_file(&trace_line(parser.blocks_size(), command, args));
}

/// Traces `command` alone where tracing is on.
pub fn trace_if_enabled(parser: &Parser, command: &wstr) {
    if trace_enabled(parser) {
        let argv: &[&'static wstr] = &[];
        trace_argv(parser, command, argv);
    }
}

/// Traces `command` and `args` where tracing is on.
pub fn trace_if_enabled_with_args<S: AsRef<wstr>>(parser: &Parser, command: &wstr, args: &[S]) {
    if trace_enabled(parser) {
        trace_argv(parser, command, args);
    }
}

/// The tests of tracing, and `logged`, which reads what the
/// Shell logs for the tests of other modules too.
#[cfg(test)]
pub(crate) mod tests {
    use std::io::{Read as _, Seek as _};
    use std::os::fd::AsRawFd as _;

    use atomos_aosh_common::ScopeGuard;

    use super::{
        trace_enabled, trace_if_enabled, trace_if_enabled_with_args, trace_line, trace_set_enabled,
    };
    use crate::flog::{activate_flog_categories_by_pattern, set_flog_file_fd};
    use crate::prelude::*;
    use crate::tests::prelude::{TestParser, serial, test_init};

    /// What the Shell writes to its log while `run` runs, with the log's
    /// categories `categories` (comma-separated) on, and off again after:
    /// the log is a file of the test's for that time, and the log goes back
    /// to standard error, its categories off, however `run` ends (a failed
    /// assertion in it included). A test that calls it holds the serial
    /// lock, since the log is the process's; what other tests log meanwhile
    /// may stand in it too.
    pub(crate) fn logged(categories: &str, run: impl FnOnce()) -> String {
        let mut log = crate::tests::prelude::ScratchFile::new();
        let categories = WString::from_str(categories);
        {
            let _restore = ScopeGuard::new(categories.clone(), |categories| {
                set_flog_file_fd(libc::STDERR_FILENO);
                if !categories.is_empty() {
                    let off: Vec<String> = categories
                        .to_string()
                        .split(',')
                        .map(|category| format!("-{category}"))
                        .collect();
                    activate_flog_categories_by_pattern(&WString::from_str(&off.join(",")));
                }
            });
            if !categories.is_empty() {
                activate_flog_categories_by_pattern(&categories);
            }
            set_flog_file_fd(log.file().as_raw_fd());
            run();
        }
        let mut text = String::new();
        let file = log.file_mut();
        file.rewind().unwrap();
        file.read_to_string(&mut text).unwrap();
        text
    }

    /// Verifies: REQ-SHELL-60. Technique: partition. Oracle: specification.
    #[test]
    fn a_trace_line_shows_its_depth_command_and_escaped_arguments() {
        let none: &[&wstr] = &[];
        assert_eq!(trace_line(1, L!("echo"), none), L!("> echo\n"));
        assert_eq!(
            trace_line(3, L!("for"), &[L!("i"), L!("in"), L!("a b")]),
            L!("--> for i in 'a b'\n")
        );
        assert_eq!(
            trace_line(0, L!(""), &[L!("ls"), L!("$x")]),
            L!("> ls '$x'\n")
        );
    }

    /// Verifies: REQ-SHELL-60. Technique: decision-table. Oracle: specification.
    #[test]
    fn tracing_follows_fish_trace_and_the_scope_s_suppression() {
        let _serial = serial();
        test_init();
        let parser = TestParser::new();
        // Tracing is the process's: off again however the test ends.
        let _off = ScopeGuard::new((), |()| trace_set_enabled(Vec::<WString>::new()));
        trace_set_enabled(Vec::<WString>::new());
        assert!(!trace_enabled(&parser));
        trace_set_enabled([L!("1").to_owned()]);
        assert!(trace_enabled(&parser));
        {
            let _suppressed = parser.push_scope(|scope| scope.suppress_fish_trace = true);
            assert!(!trace_enabled(&parser));
            trace_set_enabled([L!("1").to_owned(), L!("all").to_owned()]);
            assert!(trace_enabled(&parser));
        }
        let traced = logged("", || {
            trace_if_enabled(&parser, L!("end"));
            trace_if_enabled_with_args(&parser, L!("set"), &[L!("x")]);
        });
        assert!(traced.contains("> end\n> set x\n"), "{traced}");
        trace_set_enabled(Vec::<WString>::new());
        assert!(!trace_enabled(&parser));
        let untraced = logged("", || {
            trace_if_enabled(&parser, L!("end"));
            trace_if_enabled_with_args(&parser, L!("set"), &[L!("x")]);
        });
        assert!(!untraced.contains("> set x\n"), "{untraced}");
    }
}
