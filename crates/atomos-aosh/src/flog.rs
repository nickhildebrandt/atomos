// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/flog.rs`; the message catalogue's look-up cut;
//! English only; the categories declared by one macro, the types logged by
//! their `Display` listed by hand, the log macros public at the root alone, a
//! pattern's match answered to its caller, which says one matching none, and
//! its documentation and tests by atomos's rules.
//!
//! The Shell's debug log (`aosh --debug`, `--debug-output`): named categories,
//! each on or off, whose lines go to one descriptor, standard error unless
//! another is set.

use std::os::fd::BorrowedFd;
use std::sync::atomic::{AtomicI32, Ordering};

use atomos_aosh_widestring::wcs2bytes;
use libc::c_int;
use nix::unistd;

use crate::parse_util::unescape_wildcards;
use crate::prelude::*;
use crate::wildcard::wildcard_match;
use crate::wutil::unescape_bytes_and_write_to_fd;

/// The log's categories, one `static` each, named as `flog!` names them, with the list of all.
#[expect(
    non_upper_case_globals,
    reason = "each category's static is named by the word `flog!` and `--debug` write for it, as fish names them"
)]
pub mod categories {
    use std::sync::atomic::AtomicBool;

    use crate::prelude::*;

    /// A category of the log: its name, its description and whether it is logged.
    #[derive(Debug)]
    pub struct Category {
        /// The word `--debug` and `flog!` name the category by.
        pub name: &'static wstr,
        /// What `aosh --print-debug-categories` says of it.
        pub description: &'static wstr,
        /// Whether its lines are written.
        pub enabled: AtomicBool,
    }

    /// Declares each category once, as its `static` and its entry in the list of all, so that no
    /// category can be logged that the list, and so `--debug`, does not reach.
    macro_rules! categories {
        ($(($var:ident, $name:literal, $description:literal, $enabled:expr));* $(;)?) => {
            $(
                #[doc = concat!("The log category `", $name, "`.")]
                pub static $var: Category = Category {
                    name: L!($name),
                    description: L!($description),
                    enabled: AtomicBool::new($enabled),
                };
            )*

            /// Every category, in the order they are declared.
            #[must_use]
            pub fn all_categories() -> Vec<&'static Category> {
                vec![$(&$var,)*]
            }
        };
    }

    categories!(
        (error, "error", "Serious unexpected errors (on by default)", true);
        (debug, "debug", "Debugging aid (on by default)", true);
        (warning, "warning", "Warnings (on by default)", true);
        (warning_path, "warning-path", "Warnings about unusable paths for config/history (on by default)", true);
        (deprecated_test, "deprecated-test", "Warning about using test's zero- or one-argument modes (`test -d $foo`), which will be changed in future.", false);
        (config, "config", "Finding and reading configuration", false);
        (event, "event", "Firing events", false);
        (exec, "exec", "Errors reported by exec (on by default)", true);
        (exec_job_status, "exec-job-status", "Jobs changing status", false);
        (exec_job_exec, "exec-job-exec", "Jobs being executed", false);
        (exec_fork, "exec-fork", "Calls to fork()", false);
        (output_invalid, "output-invalid", "Trying to print invalid output", false);
        (ast_construction, "ast-construction", "Parsing fish AST", false);
        (proc_job_run, "proc-job-run", "Jobs getting started or continued", false);
        (proc_termowner, "proc-termowner", "Terminal ownership events", false);
        (proc_internal_proc, "proc-internal-proc", "Internal (non-forked) process events", false);
        (proc_reap_internal, "proc-reap-internal", "Reaping internal (non-forked) processes", false);
        (proc_reap_external, "proc-reap-external", "Reaping external (forked) processes", false);
        (proc_pgroup, "proc-pgroup", "Process groups", false);
        (env_locale, "env-locale", "Changes to locale variables", false);
        (env_export, "env-export", "Changes to exported variables", false);
        (env_dispatch, "env-dispatch", "Reacting to variables", false);
        (uvar_file, "uvar-file", "Writing/reading the universal variable store", false);
        (uvar_notifier, "uvar-notifier", "Notifications about universal variable changes", false);
        (topic_monitor, "topic-monitor", "Internal details of the topic monitor", false);
        (char_encoding, "char-encoding", "Character encoding issues", false);
        (history, "history", "Command history events", false);
        (history_file, "history-file", "Reading/Writing the history file", false);
        (profile_history, "profile-history", "History performance measurements", false);
        (synced_file_access, "synced-file-access", "Synchronized file access", false);
        (iothread, "iothread", "Background IO thread events", false);
        (fd_monitor, "fd-monitor", "FD monitor events", false);
        (term_support, "term-support", "Terminal feature detection", false);
        (reader, "reader", "The interactive reader/input system", false);
        (reader_render, "reader-render", "Rendering the command line", false);
        (complete, "complete", "The completion system", false);
        (path, "path", "Searching/using paths", false);
        (screen, "screen", "Screen repaints", false);
        (abbrs, "abbrs", "Abbreviation expansion", false);
        (refcell, "refcell", "Refcell dynamic borrowing", false);
        (autoload, "autoload", "autoloading", false);
    );
}

/// flog formats values. By default we would like to use Display, and fall back to Debug.
/// However that would require specialization. So instead we make two "separate" traits, bring them both in scope,
/// and let Rust figure it out.
/// Clients can opt a Debug type into Floggable by implementing `FloggableDebug`:
/// `impl FloggableDebug for MyType {}`.
pub trait FloggableDisplay: std::fmt::Display {
    /// Return a string representation of this thing.
    fn to_flog_str(&self) -> Vec<u8> {
        self.to_string().into_bytes()
    }
}

// Special handling for `WString` to decode PUA codepoints back into the original bytes.
impl FloggableDisplay for WString {
    fn to_flog_str(&self) -> Vec<u8> {
        wcs2bytes(self)
    }
}

impl FloggableDisplay for &wstr {
    fn to_flog_str(&self) -> Vec<u8> {
        wcs2bytes(*self)
    }
}

impl FloggableDisplay for String {}
impl FloggableDisplay for &str {}
impl FloggableDisplay for u8 {}
impl FloggableDisplay for u16 {}
impl FloggableDisplay for u32 {}
impl FloggableDisplay for u64 {}
impl FloggableDisplay for usize {}
impl FloggableDisplay for i8 {}
impl FloggableDisplay for i16 {}
impl FloggableDisplay for i32 {}
impl FloggableDisplay for i64 {}
impl FloggableDisplay for isize {}
impl FloggableDisplay for f32 {}
impl FloggableDisplay for f64 {}
impl FloggableDisplay for bool {}
impl FloggableDisplay for char {}
impl FloggableDisplay for std::io::Error {}
impl FloggableDisplay for nix::errno::Errno {}
impl FloggableDisplay for std::backtrace::Backtrace {}
impl FloggableDisplay for crate::key::Key {}
impl FloggableDisplay for std::path::Display<'_> {}
impl FloggableDisplay for std::borrow::Cow<'_, str> {}

/// A type logged by its `Debug` form, where it has no `Display`: `flog!` takes either, the
/// `Display` form first.
pub trait FloggableDebug: std::fmt::Debug {
    /// The value's `Debug` form, as bytes for the log.
    fn to_flog_str(&self) -> Vec<u8> {
        format!("{self:?}").into_bytes()
    }
}

/// Write to our flog file.
pub fn flog_impl(s: &[u8]) {
    let fd = get_flog_file_fd();
    if fd < 0 {
        return;
    }
    _ = unistd::write(unsafe { BorrowedFd::borrow_raw(fd) }, s);
}

/// Writes a line to the log where its category is on: the category's name, then each element
/// by its `Display` form (its `Debug` form where it has none), separated by spaces.
#[macro_export]
macro_rules! flog {
    ($category:ident, $($elem:expr),+ $(,)*) => {
        if $crate::flog::categories::$category.enabled.load(std::sync::atomic::Ordering::Relaxed) {
            #[allow(
                unused_imports,
                reason = "an element's type takes one of the two traits, so that one import goes unused where every element takes the other"
            )]
            use $crate::{flog::{FloggableDisplay as _, FloggableDebug as _}};
            let mut output: Vec<u8> = Vec::new();
            output.extend($crate::flog::categories::$category.name.to_flog_str());
            output.push(b':');
            $(
                {
                    output.push(b' ');
                    output.extend($elem.to_flog_str());
                }
            )+
            // We don't use locking here so we have to append our own newline to avoid multiple writes.
            output.push(b'\n');
            $crate::flog::flog_impl(&output);
        }
    };
}

/// Writes a line to the log where its category is on, its text made by `sprintf!` from a
/// format and its arguments.
#[macro_export]
macro_rules! flogf {
    ($category:ident, $fmt: expr, $($elem:expr),+ $(,)*) => {
        $crate::flog::flog!($category, $crate::wutil::sprintf!($fmt, $($elem),*))
    }
}

/// Whether the log's category is on: for a line whose making costs more than its test.
#[macro_export]
macro_rules! should_flog {
    ($category:ident) => {
        $crate::flog::categories::$category
            .enabled
            .load(std::sync::atomic::Ordering::Relaxed)
    };
}

// The crate's second way to the macros, beside the root `#[macro_export]` gives them: the
// module's path most of the Shell imports them by; not public, so the root's stays their one.
pub(crate) use {flog, flogf, should_flog};

/// Turns each category whose name matches the escaped pattern `escaped` on where `sense` holds
/// and off where not; whether any matched.
fn apply_one_wildcard(escaped: &wstr, sense: bool) -> bool {
    let pattern = unescape_wildcards(escaped);
    let mut matched = false;
    for category in categories::all_categories() {
        if wildcard_match(category.name, &pattern, false) {
            category.enabled.store(sense, Ordering::Relaxed);
            matched = true;
        }
    }
    matched
}

/// Set the active flog categories according to the given wildcard `wc`.
pub fn activate_flog_categories_by_pattern(wc_ptr: &wstr) {
    let mut wc: WString = wc_ptr.into();
    // Normalise underscores to dashes, allowing the user to be sloppy.
    for c in wc.as_char_slice_mut() {
        if *c == '_' {
            *c = '-';
        }
    }
    for s in wc.split(',') {
        let (pattern, sense) = if s.starts_with('-') {
            (s.slice_from(1), false)
        } else {
            (s, true)
        };
        if !apply_one_wildcard(pattern, sense) {
            eprintf!("Failed to match debug category: %s\n", pattern);
        }
    }
}

/// The flog output fd. Defaults to stderr. A value < 0 disables flog.
static FLOG_FD: AtomicI32 = AtomicI32::new(libc::STDERR_FILENO);

/// Sends the log's lines to `fd` from now on (`--debug-output`); a negative one writes none.
pub fn set_flog_file_fd(fd: c_int) {
    FLOG_FD.store(fd, Ordering::Relaxed);
}

/// The descriptor the log's lines go to, negative where none is written.
#[inline]
#[must_use]
pub fn get_flog_file_fd() -> c_int {
    FLOG_FD.load(Ordering::Relaxed)
}

/// Writes `s` to the log's descriptor as it stands, its escaped bytes unescaped: the lines
/// `fish_trace` writes, which no category holds.
pub fn log_extra_to_flog_file(s: &wstr) {
    unescape_bytes_and_write_to_fd(s, get_flog_file_fd());
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use super::categories::{all_categories, char_encoding, refcell};
    use super::{activate_flog_categories_by_pattern, apply_one_wildcard};
    use crate::prelude::*;
    use crate::tests::prelude::*;

    /// Verifies: REQ-SHELL-470. Technique: partition. Oracle: fish 4.10.0's documentation of
    /// `--debug` (a comma-separated list of categories, `-` before one turning it off, `_` read
    /// as `-`).
    ///
    /// A pattern turns on the categories it names, `_` read as `-`, and turns off those it names
    /// after a `-`.
    #[test]
    fn a_debug_pattern_turns_on_what_it_names_and_off_what_it_names_after_a_minus() {
        let _serial = serial();
        // Two categories no code of the Shell logs to, so that no other test writes a line meanwhile.
        let before = (
            refcell.enabled.load(Ordering::Relaxed),
            char_encoding.enabled.load(Ordering::Relaxed),
        );
        char_encoding.enabled.store(true, Ordering::Relaxed);

        activate_flog_categories_by_pattern(L!("refcell,-char_encoding"));
        assert!(refcell.enabled.load(Ordering::Relaxed));
        assert!(!char_encoding.enabled.load(Ordering::Relaxed));

        activate_flog_categories_by_pattern(L!("-ref*"));
        assert!(!refcell.enabled.load(Ordering::Relaxed));

        refcell.enabled.store(before.0, Ordering::Relaxed);
        char_encoding.enabled.store(before.1, Ordering::Relaxed);
    }

    /// Verifies: REQ-SHELL-470. Technique: partition. Oracle: the requirement (each pattern that
    /// matches no category is said on standard error).
    ///
    /// A pattern that names no category, after a `-` or not, wildcard or not, matches none, which
    /// its caller says; one that names a category matches it.
    #[test]
    fn a_pattern_naming_no_category_matches_none_and_one_naming_a_category_matches_it() {
        let _serial = serial();
        // Standard error's writer waits on the principal topic monitor.
        test_init();
        let before = refcell.enabled.load(Ordering::Relaxed);

        assert!(!apply_one_wildcard(L!("nosuch"), true));
        assert!(!apply_one_wildcard(L!("nosuch*"), false));
        assert!(apply_one_wildcard(L!("ref*"), true));
        assert!(refcell.enabled.load(Ordering::Relaxed));
        // Said on standard error, and nothing turned off.
        activate_flog_categories_by_pattern(L!("-nosuch*"));
        assert!(refcell.enabled.load(Ordering::Relaxed));

        refcell.enabled.store(before, Ordering::Relaxed);
    }

    /// Verifies: REQ-SHELL-470. Technique: partition. Oracle: invariant (every category is
    /// reached by `--debug` once).
    ///
    /// The list of all categories holds each one once, by the name `flog!` writes for it.
    #[test]
    fn every_category_is_listed_once_by_its_name() {
        let categories = all_categories();
        let mut names: Vec<&wstr> = categories.iter().map(|category| category.name).collect();
        let count = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), count);
        assert!(names.contains(&L!("char-encoding")));
    }
}
