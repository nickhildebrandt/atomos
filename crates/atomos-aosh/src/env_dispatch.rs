// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/env_dispatch.rs`; the process environment left
//! unchanged, the time zone's handler, the message catalogue's update and
//! every locale variable's handler cut (the C library's locale is never
//! set, D-20261224-0545-3), the table's handlers
//! typed in place of its macro, and its names, documentation and lints by
//! atomos's rules.
//!
//! What the Shell does when one of the variables it watches changes: a table
//! from each watched variable's name to its handler, which the environment
//! calls on every change ([`env_dispatch_var_change`]), and the handlers run
//! once at the start ([`env_dispatch_init`]).

use std::collections::HashMap;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicBool, Ordering};

use atomos_aosh_wcstringutil::{bool_from_string, string_prefixes_string};

use crate::common::init_special_chars_once;
use crate::complete::complete_invalidate_path;
use crate::env::{DEFAULT_READ_BYTE_LIMIT, EnvStack, EnvVar, Environment as _, READ_BYTE_LIMIT};
use crate::flog::flog;
use crate::function;
use crate::input::{update_wait_on_escape_ms, update_wait_on_sequence_key_ms};
use crate::prelude::*;
use crate::reader::{
    CursorEndMode, CursorSelectionMode, reader_change_cursor_end_mode,
    reader_change_cursor_selection_mode, reader_change_history, reader_schedule_prompt_repaint,
    reader_set_autosuggestion_enabled, reader_set_transient_prompt,
};
use crate::screen::{IS_DUMB, ONLY_GRAYSCALE, screen_set_midnight_commander_hack};
use crate::terminal::ColourSupport;
use crate::wutil::fish_wcstoi;

/// Whether to use `posix_spawn()` when possible.
static USE_POSIX_SPAWN: AtomicBool = AtomicBool::new(false);

/// The variable dispatch table.
static VAR_DISPATCH_TABLE: LazyLock<VarDispatchTable> = LazyLock::new(watched_variables_table);

/// A new table of each watched variable's handler: what
/// [`VAR_DISPATCH_TABLE`] holds once it is initialised.
fn watched_variables_table() -> VarDispatchTable {
    let mut table = VarDispatchTable::default();

    table.add(L!("TERM"), Handler::Repainting(handle_term_change));

    table.add(
        L!("COLORTERM"),
        Handler::Repainting(handle_fish_term_change),
    );
    table.add(
        L!("fish_term256"),
        Handler::Repainting(handle_fish_term_change),
    );
    table.add(
        L!("fish_term24bit"),
        Handler::Repainting(handle_fish_term_change),
    );
    table.add(
        L!("fish_escape_delay_ms"),
        Handler::Plain(update_wait_on_escape_ms),
    );
    table.add(
        L!("fish_sequence_key_delay_ms"),
        Handler::Plain(update_wait_on_sequence_key_ms),
    );
    table.add(L!("fish_emoji_width"), Handler::Plain(handle_emoji_width));
    table.add(
        L!("fish_ambiguous_width"),
        Handler::Plain(handle_change_ambiguous_width),
    );
    table.add(L!("LINES"), Handler::Plain(handle_term_size_change));
    table.add(L!("COLUMNS"), Handler::Plain(handle_term_size_change));
    table.add(
        L!("fish_complete_path"),
        Handler::Plain(handle_complete_path_change),
    );
    table.add(
        L!("fish_function_path"),
        Handler::Plain(handle_function_path_change),
    );
    table.add(
        L!("fish_read_limit"),
        Handler::Plain(handle_read_limit_change),
    );
    table.add(
        L!("fish_history"),
        Handler::Plain(handle_fish_history_change),
    );
    table.add(
        L!("fish_autosuggestion_enabled"),
        Handler::Plain(handle_autosuggestion_change),
    );
    table.add(
        L!("fish_transient_prompt"),
        Handler::Plain(handle_transient_prompt_change),
    );
    table.add(
        L!("fish_use_posix_spawn"),
        Handler::Plain(handle_fish_use_posix_spawn_change),
    );
    table.add(L!("fish_trace"), Handler::Plain(handle_fish_trace));
    table.add(
        L!("fish_cursor_selection_mode"),
        Handler::Plain(handle_fish_cursor_selection_mode_change),
    );
    table.add(
        L!("fish_cursor_end_mode"),
        Handler::Plain(handle_fish_cursor_end_mode_change),
    );

    table
}

/// What the change of one watched variable calls.
#[derive(Debug, Clone, Copy)]
enum Handler {
    /// A handler of the variables alone.
    Plain(fn(&EnvStack)),
    /// A handler of the variables and of whether the prompt's repaint is
    /// suppressed: a change that shows on the prompt repaints it.
    Repainting(fn(&EnvStack, bool)),
}

/// The table from each watched variable's name to its handler.
#[derive(Debug, Default)]
struct VarDispatchTable {
    /// Each watched variable's handler, by the variable's name.
    table: HashMap<&'static wstr, Handler>,
}

impl VarDispatchTable {
    /// Adds the handler of the variable `name`.
    ///
    /// # Panics
    /// If `name` has a handler already: the table names each variable once.
    fn add(&mut self, name: &'static wstr, handler: Handler) {
        let previous = self.table.insert(name, handler);
        assert!(
            previous.is_none(),
            "the dispatch table names {name} once, yet it was added twice"
        );
    }

    /// Calls the handler of the variable `key`, where it has one.
    fn dispatch(&self, key: &wstr, vars: &EnvStack, suppress_repaint: bool) {
        match self.table.get(key) {
            Some(Handler::Plain(handler)) => handler(vars),
            Some(Handler::Repainting(handler)) => handler(vars, suppress_repaint),
            None => {}
        }
    }
}

/// Updates the width the Shell gives an emoji
/// ([`FISH_EMOJI_WIDTH`](atomos_aosh_fallback::FISH_EMOJI_WIDTH)) from
/// `$fish_emoji_width`: 1 or 2, 1 for a value that is no number, 2 when the
/// variable is unset. The reader calls it when it starts.
pub fn handle_emoji_width(vars: &EnvStack) {
    use atomos_aosh_fallback::FISH_EMOJI_WIDTH;

    if let Some(width_text) = vars.get(L!("fish_emoji_width")) {
        // The only valid values are 1 or 2; we default to 1 if it was an invalid int.
        let new_width = fish_wcstoi(&width_text.as_string())
            .unwrap_or(1)
            .clamp(1, 2);
        let new_width = usize::try_from(new_width).unwrap_or_default();
        FISH_EMOJI_WIDTH.store(new_width, Ordering::Relaxed);
        flog!(
            term_support,
            "Overriding default fish_emoji_width w/",
            new_width
        );
    } else {
        let width = 2_usize;
        FISH_EMOJI_WIDTH.store(width, Ordering::Relaxed);
        flog!(term_support, "default emoji width:", width);
    }
}

/// Where a variable changed: what decides whether the change repaints the
/// prompt.
#[derive(Debug, Clone, Copy)]
pub struct VarChangeMilieu {
    /// Whether the prompt is being repainted already: a change then asks
    /// for no further repaint.
    pub is_repainting: bool,
    /// Whether the variable changed in the global or the universal scope:
    /// a change of a local or function-scoped variable repaints nothing.
    pub global_or_universal: bool,
}

/// Reacts to the change of the variable `key` in `vars`: calls its handler,
/// where the dispatch table has one and is initialised, and repaints the
/// prompt for a change of a `fish_color_` or `fish_pager_color_` variable
/// that `milieu` lets repaint. The environment calls it on every change.
pub fn env_dispatch_var_change(milieu: VarChangeMilieu, key: &wstr, vars: &EnvStack) {
    let suppress_repaint = milieu.is_repainting || !milieu.global_or_universal;

    // We want to ignore variable changes until the dispatch table is explicitly initialised.
    if let Some(dispatch_table) = LazyLock::get(&VAR_DISPATCH_TABLE) {
        dispatch_table.dispatch(key, vars, suppress_repaint);
    }

    if !suppress_repaint
        && (string_prefixes_string(L!("fish_color_"), key)
            // TODO Don't re-exec prompt when only a pager colour changed.
            || string_prefixes_string(L!("fish_pager_color_"), key))
    {
        reader_schedule_prompt_repaint();
    }
}

/// Updates the colour support from the terminal's variables and repaints
/// the prompt where that is not suppressed.
fn handle_fish_term_change(vars: &EnvStack, suppress_repaint: bool) {
    update_colour_support(vars);
    if !suppress_repaint {
        reader_schedule_prompt_repaint();
    }
}

/// Updates the width of an ambiguous-width character from
/// `$fish_ambiguous_width`, 1 for a value that is no number.
fn handle_change_ambiguous_width(vars: &EnvStack) {
    let new_width = vars
        .get(L!("fish_ambiguous_width"))
        .map(|variable| variable.as_string())
        // We use the default value of 1 if it was an invalid int.
        .and_then(|fish_ambiguous_width| fish_wcstoi(&fish_ambiguous_width).ok())
        .unwrap_or(1);
    // Clamp in case of negative values.
    let new_width = usize::try_from(new_width).unwrap_or_default();
    atomos_aosh_fallback::FISH_AMBIGUOUS_WIDTH.store(new_width, Ordering::Relaxed);
}

/// Takes the terminal's size from `$LINES` and `$COLUMNS`.
fn handle_term_size_change(vars: &EnvStack) {
    crate::termsize::handle_columns_lines_var_change(vars);
}

/// Changes the reader's history to the one `$fish_history` names.
fn handle_fish_history_change(vars: &EnvStack) {
    let history_id = crate::history::history_id(vars);
    reader_change_history(history_id);
}

/// Whether the cursor mode variable `name` says `inclusive`.
fn says_inclusive(vars: &EnvStack, name: &wstr) -> bool {
    vars.get(name)
        .as_ref()
        .map(EnvVar::as_string)
        .is_some_and(|value| value == "inclusive")
}

/// Sets the reader's selection mode from `$fish_cursor_selection_mode`:
/// inclusive where it says `inclusive`, exclusive otherwise. The reader
/// calls it when it starts.
pub fn handle_fish_cursor_selection_mode_change(vars: &EnvStack) {
    let mode = if says_inclusive(vars, L!("fish_cursor_selection_mode")) {
        CursorSelectionMode::Inclusive
    } else {
        CursorSelectionMode::Exclusive
    };

    reader_change_cursor_selection_mode(mode);
}

/// Sets the reader's cursor end mode from `$fish_cursor_end_mode`:
/// inclusive where it says `inclusive`, exclusive otherwise. The reader
/// calls it when it starts.
pub fn handle_fish_cursor_end_mode_change(vars: &EnvStack) {
    let mode = if says_inclusive(vars, L!("fish_cursor_end_mode")) {
        CursorEndMode::Inclusive
    } else {
        CursorEndMode::Exclusive
    };

    reader_change_cursor_end_mode(mode);
}

/// Turns autosuggestions on or off from `$fish_autosuggestion_enabled`.
fn handle_autosuggestion_change(vars: &EnvStack) {
    reader_set_autosuggestion_enabled(vars);
}

/// Turns the transient prompt on or off from `$fish_transient_prompt`.
fn handle_transient_prompt_change(vars: &EnvStack) {
    reader_set_transient_prompt(vars);
}

/// Forgets the functions' path, which `$fish_function_path` changed.
fn handle_function_path_change(_: &EnvStack) {
    function::invalidate_path();
}

/// Forgets the completions' path, which `$fish_complete_path` changed.
fn handle_complete_path_change(_: &EnvStack) {
    complete_invalidate_path();
}

/// Takes the terminal's kind from `$TERM` and repaints the prompt where
/// that is not suppressed.
fn handle_term_change(vars: &EnvStack, suppress_repaint: bool) {
    init_terminal(vars);
    if !suppress_repaint {
        reader_schedule_prompt_repaint();
    }
}

/// Sets whether the Shell starts processes by `posix_spawn()` from
/// `$fish_use_posix_spawn`: yes where it is unset, empty or true.
fn handle_fish_use_posix_spawn_change(vars: &EnvStack) {
    // Note that if the variable is missing or empty we default to true.
    if let Some(var) = vars.get(L!("fish_use_posix_spawn")) {
        let use_posix_spawn = var.is_empty() || bool_from_string(&var.as_string());
        USE_POSIX_SPAWN.store(use_posix_spawn, Ordering::Relaxed);
    } else {
        USE_POSIX_SPAWN.store(true, Ordering::Relaxed);
    }
}

/// Allow the user to override the limits on how much data the `read` command will process. This is
/// primarily intended for testing, but could also be used directly by users in special situations.
fn handle_read_limit_change(vars: &EnvStack) {
    let read_byte_limit = vars
        .get_unless_empty(L!("fish_read_limit"))
        .map(|variable| variable.as_string())
        .and_then(|value| {
            // We use fish_wcstoul() to support leading/trailing whitespace
            let limit = crate::wutil::fish_wcstoul(&value)
                .ok()
                // wcstoul() returns a u64 but want a usize. Handle overflow on 32-bit platforms.
                .and_then(|limit| usize::try_from(limit).ok());
            if limit.is_none() {
                // We intentionally warn here even in non-interactive mode.
                flog!(warning, "Ignoring invalid $fish_read_limit");
            }
            limit
        });

    match read_byte_limit {
        Some(new_limit) => READ_BYTE_LIMIT.store(new_limit, Ordering::Relaxed),
        None => READ_BYTE_LIMIT.store(DEFAULT_READ_BYTE_LIMIT, Ordering::Relaxed),
    }
}

/// Turns tracing on or off, for the categories `$fish_trace` names.
fn handle_fish_trace(vars: &EnvStack) {
    crate::trace::trace_set_enabled(
        vars.get_unless_empty(L!("fish_trace"))
            .map_or_else(Vec::new, |var| var.as_list().to_vec()),
    );
}

/// Runs the handlers the Shell needs at its start, then initialises the
/// dispatch table, so that the environment's later changes reach their
/// handlers. The environment calls it once its variables stand.
pub fn env_dispatch_init(vars: &EnvStack) {
    run_inits(vars);
    // env_dispatch_var_change() purposely suppresses change notifications until the dispatch table
    // was initialised elsewhere (either explicitly as below or via deref of VAR_DISPATCH_TABLE).
    LazyLock::force(&VAR_DISPATCH_TABLE);
}

/// Runs the subset of dispatch functions that need to be called at startup.
fn run_inits(vars: &EnvStack) {
    init_special_chars_once();
    init_terminal(vars);
    handle_emoji_width(vars);
    update_wait_on_escape_ms(vars);
    update_wait_on_sequence_key_ms(vars);
    handle_read_limit_change(vars);
    handle_fish_use_posix_spawn_change(vars);
    handle_fish_trace(vars);
}

/// Whether the terminal takes 24-bit colour, from the variables that say
/// so, in their order of precedence: `$fish_term24bit`, `$STY` (GNU
/// screen, which wants it asked for), `$COLORTERM`, and else every terminal
/// but `xterm-16color` and Apple's Terminal.
fn supports_24bit(vars: &EnvStack, is_xterm_16_colour: bool) -> bool {
    if let Some(fish_term24bit) = vars.get(L!("fish_term24bit")).map(|v| v.as_string()) {
        // $fish_term24bit
        let supports_24bit = bool_from_string(&fish_term24bit);
        flog!(
            term_support,
            "$fish_term24bit preference: 24-bit color",
            if supports_24bit {
                "enabled"
            } else {
                "disabled"
            }
        );
        supports_24bit
    } else if vars.get(L!("STY")).is_some() {
        // TODO(term-workaround)
        // Screen requires "truecolor on" to enable true-colour sequences, so we ignore them
        // unless force-enabled.
        flog!(term_support, "True-color support: disabled for screen");
        false
    } else if let Some(colour_term) = vars.get(L!("COLORTERM")).map(|v| v.as_string()) {
        // If someone sets $COLORTERM, that's the sort of colour they want.
        let supports_24bit = colour_term == "truecolor" || colour_term == "24bit";
        flog!(
            term_support,
            "True-color support",
            if supports_24bit {
                "enabled"
            } else {
                "disabled"
            },
            "per $COLORTERM",
            colour_term
        );
        supports_24bit
    } else {
        let supports_24bit = !is_xterm_16_colour && {
            // TODO(term-workaround)
            vars.get_unless_empty(L!("TERM_PROGRAM"))
                .is_none_or(|term| term.as_list()[0] != "Apple_Terminal")
        };
        flog!(
            term_support,
            "True-color support",
            if supports_24bit {
                "enabled"
            } else {
                "disabled"
            },
        );
        supports_24bit
    }
}

/// Updates our idea of whether we support term256 and term24bit (see fish-shell issue 10222).
fn update_colour_support(vars: &EnvStack) {
    // Detect or infer term256 support. If fish_term256 is set, we respect it. Otherwise, infer it
    // from $TERM.

    let is_xterm_16_colour = {
        let term = vars.get_unless_empty(L!("TERM"));
        let term = term.as_ref().map_or(L!(""), |term| &term.as_list()[0]);
        term == "xterm-16color"
    };

    let supports_256_colours = if let Some(fish_term256) = vars.get(L!("fish_term256")) {
        let ok = bool_from_string(&fish_term256.as_string());
        flog!(
            term_support,
            "256-color support determined by $fish_term256:",
            ok
        );
        ok
    } else {
        !is_xterm_16_colour
    };

    crate::terminal::set_colour_support(ColourSupport {
        term_256color: supports_256_colours,
        term_24bit: supports_24bit(vars, is_xterm_16_colour),
    });
}

/// The variable whose presence says the Shell runs inside Midnight
/// Commander, which needs the screen's workaround; the reader and the
/// terminal's hand-off read it too.
pub const MIDNIGHT_COMMANDER_SID: &wstr = L!("MC_SID");

/// Takes the terminal's kind from `$TERM` (a dumb or a grayscale one), the
/// Midnight Commander workaround from [`MIDNIGHT_COMMANDER_SID`], and the
/// colour support.
fn init_terminal(vars: &EnvStack) {
    let term = vars.get(L!("TERM"));
    let term = term
        .as_ref()
        .and_then(|v| v.as_list().first())
        .map_or(L!(""), WString::as_utfstr);

    IS_DUMB.store(term == "dumb");
    ONLY_GRAYSCALE.store(term == "ansi-m" || term == "linux-m" || term == "xterm-mono");

    // TODO(term-workaround)
    if vars.get(MIDNIGHT_COMMANDER_SID).is_some() {
        screen_set_midnight_commander_hack();
    }

    update_colour_support(vars);
}

/// Whether the Shell starts a process by `posix_spawn()` where it can
/// (`$fish_use_posix_spawn`); the executor asks it for each process.
#[must_use]
pub fn use_posix_spawn() -> bool {
    USE_POSIX_SPAWN.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsRawFd as _;
    use std::sync::atomic::Ordering;

    use atomos_aosh_fallback::{FISH_AMBIGUOUS_WIDTH, FISH_EMOJI_WIDTH};

    use super::{
        USE_POSIX_SPAWN, handle_change_ambiguous_width, handle_emoji_width,
        handle_fish_use_posix_spawn_change, handle_read_limit_change, init_terminal,
        supports_24bit, update_colour_support, use_posix_spawn, watched_variables_table,
    };
    use crate::builtins::tests::ran;
    use crate::env::{
        DEFAULT_READ_BYTE_LIMIT, EnvMode, EnvSetMode, EnvStack, EnvStackSetResult, READ_BYTE_LIMIT,
    };
    use crate::flog::{categories, get_flog_file_fd, set_flog_file_fd};
    use crate::prelude::*;
    use crate::reader::reader_in_interactive_read;
    use crate::screen::{IS_DUMB, ONLY_GRAYSCALE, screen_clear_midnight_commander_hack};
    use crate::terminal::{ColourSupport, colour_support, set_colour_support};
    use crate::termsize::{Termsize, termsize_last};
    use crate::tests::prelude::{serial, test_init};

    /// The variables of a case, as `(name, value)`.
    type Pairs = &'static [(&'static str, &'static str)];

    /// What a case asks of the Shell after its variable changed.
    type Probe = fn() -> bool;

    /// A stack whose local scope holds each of `pairs`, a variable's name
    /// and its one value; its globals are the process's.
    fn variables(pairs: &[(&str, &str)]) -> EnvStack {
        let stack = EnvStack::new();
        let local = EnvSetMode::new(EnvMode::LOCAL, false);
        for (name, value) in pairs {
            let result = stack.set_one(&WString::from_str(name), local, WString::from_str(value));
            assert_eq!(result, EnvStackSetResult::Ok, "{name}");
        }
        stack
    }

    /// Whether no interactive reader reads: what a handler of the reader
    /// leaves, as none reads in a test.
    fn no_reader_runs() -> bool {
        !reader_in_interactive_read()
    }

    /// The process-wide settings the handlers change, kept when made and
    /// given back when dropped, so that no other test sees a test's.
    struct SettingsKept {
        /// The width of an emoji.
        emoji_width: usize,
        /// The width of an ambiguous-width character.
        ambiguous_width: usize,
        /// The limit of what `read` takes.
        read_byte_limit: usize,
        /// Whether processes start by `posix_spawn()`.
        posix_spawn: bool,
        /// The colours the terminal draws.
        colour_support: ColourSupport,
        /// Whether the terminal is dumb.
        dumb: bool,
        /// Whether the terminal draws greys alone.
        monochrome: bool,
    }

    impl SettingsKept {
        /// Keeps the settings as they stand.
        fn now() -> Self {
            Self {
                emoji_width: FISH_EMOJI_WIDTH.load(Ordering::Relaxed),
                ambiguous_width: FISH_AMBIGUOUS_WIDTH.load(Ordering::Relaxed),
                read_byte_limit: READ_BYTE_LIMIT.load(Ordering::Relaxed),
                posix_spawn: USE_POSIX_SPAWN.load(Ordering::Relaxed),
                colour_support: colour_support(),
                dumb: IS_DUMB.load(),
                monochrome: ONLY_GRAYSCALE.load(),
            }
        }
    }

    impl Drop for SettingsKept {
        fn drop(&mut self) {
            FISH_EMOJI_WIDTH.store(self.emoji_width, Ordering::Relaxed);
            FISH_AMBIGUOUS_WIDTH.store(self.ambiguous_width, Ordering::Relaxed);
            READ_BYTE_LIMIT.store(self.read_byte_limit, Ordering::Relaxed);
            USE_POSIX_SPAWN.store(self.posix_spawn, Ordering::Relaxed);
            set_colour_support(self.colour_support);
            IS_DUMB.store(self.dumb);
            ONLY_GRAYSCALE.store(self.monochrome);
            // No test runs inside Midnight Commander: a test that names `MC_SID` turned the
            // screen's workaround on.
            screen_clear_midnight_commander_hack();
        }
    }

    /// The terminal support's log on and the log written to a file, while
    /// held; the log's place and whether the category was on restored after.
    struct TerminalSupportLogged {
        /// The log.
        file: crate::tests::prelude::ScratchFile,
        /// The log's descriptor before.
        before: i32,
        /// Whether the category was on before.
        was_on: bool,
    }

    impl TerminalSupportLogged {
        /// Starts logging the terminal support to a file.
        fn start() -> Self {
            let file = crate::tests::prelude::ScratchFile::new();
            let before = get_flog_file_fd();
            set_flog_file_fd(file.file().as_raw_fd());
            let was_on = categories::term_support
                .enabled
                .swap(true, Ordering::Relaxed);
            Self {
                file,
                before,
                was_on,
            }
        }

        /// What was logged.
        fn text(&self) -> String {
            std::fs::read_to_string(self.file.path()).expect("the log")
        }
    }

    impl Drop for TerminalSupportLogged {
        fn drop(&mut self) {
            categories::term_support
                .enabled
                .store(self.was_on, Ordering::Relaxed);
            set_flog_file_fd(self.before);
        }
    }

    /// Verifies: REQ-SHELL-493. Technique: partition (each watched
    /// variable, of a plain handler and of one that repaints, the repaint
    /// suppressed and not). Oracle: fish 4.10.0's behaviour (its
    /// `env_dispatch.rs` table: the variables REQ-SHELL-493 names, with
    /// REQ-SHELL-60's `fish_trace` and REQ-SHELL-122's two delays, are the
    /// table's; each variable's handler takes the change, and a handler of
    /// the reader changes nothing while no reader runs).
    #[test]
    fn a_change_of_a_watched_variable_reaches_its_handler_through_the_table() {
        let _serial = serial();
        test_init();
        let _kept = SettingsKept::now();
        let table = watched_variables_table();
        let mut watched: Vec<String> = table.table.keys().map(ToString::to_string).collect();
        watched.sort();
        let mut named = [
            "fish_emoji_width",
            "fish_ambiguous_width",
            "COLUMNS",
            "LINES",
            "fish_history",
            "fish_cursor_selection_mode",
            "fish_cursor_end_mode",
            "fish_autosuggestion_enabled",
            "fish_transient_prompt",
            "fish_function_path",
            "fish_complete_path",
            "TERM",
            "fish_term24bit",
            "fish_term256",
            "COLORTERM",
            "fish_use_posix_spawn",
            "fish_read_limit",
            "fish_trace",
            "fish_escape_delay_ms",
            "fish_sequence_key_delay_ms",
        ];
        named.sort_unstable();
        assert_eq!(watched, named);
        let cases: [(&str, &str, Probe); 16] = [
            ("fish_emoji_width", "1", || {
                FISH_EMOJI_WIDTH.load(Ordering::Relaxed) == 1
            }),
            ("fish_ambiguous_width", "2", || {
                FISH_AMBIGUOUS_WIDTH.load(Ordering::Relaxed) == 2
            }),
            ("fish_read_limit", "7", || {
                READ_BYTE_LIMIT.load(Ordering::Relaxed) == 7
            }),
            ("fish_use_posix_spawn", "0", || !use_posix_spawn()),
            ("TERM", "dumb", || IS_DUMB.load() && !ONLY_GRAYSCALE.load()),
            ("fish_term256", "0", || !colour_support().term_256color),
            ("fish_term24bit", "1", || colour_support().term_24bit),
            ("COLORTERM", "truecolor", || colour_support().term_24bit),
            ("fish_history", "dispatched", no_reader_runs),
            ("fish_cursor_selection_mode", "inclusive", no_reader_runs),
            ("fish_cursor_end_mode", "inclusive", no_reader_runs),
            ("fish_autosuggestion_enabled", "0", no_reader_runs),
            ("fish_transient_prompt", "1", no_reader_runs),
            ("fish_function_path", "/nonexistent", no_reader_runs),
            ("fish_complete_path", "/nonexistent", no_reader_runs),
            ("no_watched_variable", "1", no_reader_runs),
        ];
        for suppress_repaint in [true, false] {
            for (name, value, took) in cases {
                let changed = variables(&[(name, value)]);
                table.dispatch(&WString::from_str(name), &changed, suppress_repaint);
                assert!(
                    took(),
                    "{name} {value} (repaint suppressed: {suppress_repaint})"
                );
            }
        }
    }

    /// Verifies: REQ-SHELL-493. Technique: state transition (`$COLUMNS`
    /// and `$LINES` set as globals, then erased, each change dispatched
    /// through the table). Oracle: fish 4.10.0's documentation of the two
    /// variables (the terminal's size is taken from them while they are set,
    /// 80 by 24 where they are not and no terminal answers).
    #[test]
    fn the_terminal_s_size_follows_columns_and_lines_through_the_table() {
        let _serial = serial();
        test_init();
        let table = watched_variables_table();
        let stack = EnvStack::new();
        let global = EnvSetMode::new(EnvMode::GLOBAL, false);
        for (name, value) in [("COLUMNS", "90"), ("LINES", "30")] {
            let result = stack.set_one(&WString::from_str(name), global, WString::from_str(value));
            assert_eq!(result, EnvStackSetResult::Ok, "{name}");
            table.dispatch(&WString::from_str(name), &stack, true);
        }
        let set = termsize_last();
        for name in ["COLUMNS", "LINES"] {
            let result = stack.remove(&WString::from_str(name), global);
            assert_eq!(result, EnvStackSetResult::Ok, "{name}");
            table.dispatch(&WString::from_str(name), &stack, true);
        }
        assert_eq!((set.width(), set.height()), (90, 30));
        assert_eq!(termsize_last(), Termsize::defaults());
    }

    /// Verifies: REQ-SHELL-493. Technique: boundary (`fish_emoji_width`
    /// unset, below 1, 1, 2, above 2, and no number). Oracle: fish 4.10.0's
    /// behaviour (an emoji is 1 or 2 columns wide, 1 for a value that is no
    /// number, 2 where the variable is unset; the choice logged under
    /// `term-support`).
    #[test]
    fn an_emoji_is_one_or_two_columns_wide_as_fish_emoji_width_says() {
        let _serial = serial();
        test_init();
        let _kept = SettingsKept::now();
        let cases: [(Pairs, usize, &str); 7] = [
            (&[], 2, "term-support: default emoji width: 2"),
            (&[("fish_emoji_width", "-4")], 1, "w/ 1"),
            (&[("fish_emoji_width", "0")], 1, "w/ 1"),
            (&[("fish_emoji_width", "1")], 1, "w/ 1"),
            (&[("fish_emoji_width", "2")], 2, "w/ 2"),
            (&[("fish_emoji_width", "3")], 2, "w/ 2"),
            (&[("fish_emoji_width", "wide")], 1, "w/ 1"),
        ];
        for (pairs, width, logged) in cases {
            let log = TerminalSupportLogged::start();
            handle_emoji_width(&variables(pairs));
            let text = log.text();
            drop(log);
            assert_eq!(FISH_EMOJI_WIDTH.load(Ordering::Relaxed), width, "{pairs:?}");
            assert!(text.contains(logged), "{pairs:?}: {text}");
        }
    }

    /// Verifies: REQ-SHELL-493. Technique: boundary (`fish_ambiguous_width`
    /// unset, negative, 1, 2 and no number). Oracle: fish 4.10.0's
    /// behaviour (the value taken as it is, 1 where it is unset or no
    /// number, a negative one brought to 0).
    #[test]
    fn an_ambiguous_width_character_is_as_wide_as_fish_ambiguous_width_says() {
        let _serial = serial();
        test_init();
        let _kept = SettingsKept::now();
        let cases: [(&[(&str, &str)], usize); 5] = [
            (&[], 1),
            (&[("fish_ambiguous_width", "-1")], 0),
            (&[("fish_ambiguous_width", "1")], 1),
            (&[("fish_ambiguous_width", "2")], 2),
            (&[("fish_ambiguous_width", "narrow")], 1),
        ];
        for (pairs, width) in cases {
            handle_change_ambiguous_width(&variables(pairs));
            assert_eq!(
                FISH_AMBIGUOUS_WIDTH.load(Ordering::Relaxed),
                width,
                "{pairs:?}"
            );
        }
    }

    /// Verifies: REQ-SHELL-74. Technique: partition (`fish_read_limit`
    /// unset, a number, and no number). Oracle: fish 4.10.0's behaviour
    /// (the limit the number given, else the default of 1 GiB, a value
    /// that is no number warned of).
    #[test]
    fn the_read_limit_is_fish_read_limit_or_the_default_with_a_warning_for_no_number() {
        let _serial = serial();
        test_init();
        let _kept = SettingsKept::now();
        let cases: [(Pairs, usize, bool); 3] = [
            (&[], DEFAULT_READ_BYTE_LIMIT, false),
            (&[("fish_read_limit", "100")], 100, false),
            (
                &[("fish_read_limit", "many")],
                DEFAULT_READ_BYTE_LIMIT,
                true,
            ),
        ];
        for (pairs, limit, warned) in cases {
            let log = TerminalSupportLogged::start();
            handle_read_limit_change(&variables(pairs));
            let text = log.text();
            drop(log);
            assert_eq!(READ_BYTE_LIMIT.load(Ordering::Relaxed), limit, "{pairs:?}");
            assert_eq!(
                text.contains("warning: Ignoring invalid $fish_read_limit"),
                warned,
                "{pairs:?}: {text}"
            );
        }
    }

    /// Verifies: REQ-SHELL-493. Technique: partition
    /// (`fish_use_posix_spawn` unset, true, false). Oracle: fish 4.10.0's
    /// behaviour (`posix_spawn()` used where the variable is unset, empty
    /// or true).
    #[test]
    fn processes_start_by_posix_spawn_unless_fish_use_posix_spawn_is_false() {
        let _serial = serial();
        test_init();
        let _kept = SettingsKept::now();
        let cases: [(&[(&str, &str)], bool); 4] = [
            (&[], true),
            (&[("fish_use_posix_spawn", "yes")], true),
            (&[("fish_use_posix_spawn", "1")], true),
            (&[("fish_use_posix_spawn", "0")], false),
        ];
        for (pairs, spawns) in cases {
            handle_fish_use_posix_spawn_change(&variables(pairs));
            assert_eq!(use_posix_spawn(), spawns, "{pairs:?}");
        }
    }

    /// Verifies: REQ-SHELL-106. Technique: decision table
    /// (`fish_term24bit` true and false, `STY`, `COLORTERM` truecolor,
    /// 24bit and other, `TERM_PROGRAM` Apple's Terminal and another, and
    /// `xterm-16color`). Oracle: fish 4.10.0's behaviour (its precedence:
    /// `fish_term24bit`, then GNU screen, then `COLORTERM`, then every
    /// terminal but `xterm-16color` and Apple's Terminal; each decision
    /// logged under `term-support`).
    #[test]
    fn the_terminal_takes_24_bit_colour_as_its_variables_say_in_their_order() {
        let _serial = serial();
        test_init();
        let cases: [(Pairs, bool, bool, &str); 10] = [
            (
                &[("fish_term24bit", "1"), ("STY", "screen")],
                false,
                true,
                "term-support: $fish_term24bit preference: 24-bit color enabled",
            ),
            (
                &[("fish_term24bit", "0"), ("COLORTERM", "truecolor")],
                false,
                false,
                "term-support: $fish_term24bit preference: 24-bit color disabled",
            ),
            (
                &[("STY", "screen"), ("COLORTERM", "truecolor")],
                false,
                false,
                "term-support: True-color support: disabled for screen",
            ),
            (
                &[("COLORTERM", "truecolor")],
                true,
                true,
                "term-support: True-color support enabled per $COLORTERM truecolor",
            ),
            (
                &[("COLORTERM", "24bit")],
                false,
                true,
                "term-support: True-color support enabled per $COLORTERM 24bit",
            ),
            (
                &[("COLORTERM", "256")],
                false,
                false,
                "term-support: True-color support disabled per $COLORTERM 256",
            ),
            (
                &[("TERM_PROGRAM", "Apple_Terminal")],
                false,
                false,
                "term-support: True-color support disabled",
            ),
            (
                &[("TERM_PROGRAM", "iTerm.app")],
                false,
                true,
                "term-support: True-color support enabled",
            ),
            (&[], false, true, "term-support: True-color support enabled"),
            (
                &[],
                true,
                false,
                "term-support: True-color support disabled",
            ),
        ];
        for (pairs, is_xterm_16_colour, takes, logged) in cases {
            let log = TerminalSupportLogged::start();
            let taken = supports_24bit(&variables(pairs), is_xterm_16_colour);
            let text = log.text();
            drop(log);
            assert_eq!(taken, takes, "{pairs:?} {is_xterm_16_colour}");
            assert!(text.contains(logged), "{pairs:?}: {text}");
        }
    }

    /// Verifies: REQ-SHELL-106. Technique: decision table (`fish_term256`
    /// true and false, and unset with `TERM` `xterm-16color` and another).
    /// Oracle: fish 4.10.0's behaviour (`fish_term256` decides the
    /// 256-colour palette where it is set, else every terminal but
    /// `xterm-16color` has it; the decision logged under `term-support`).
    #[test]
    fn the_terminal_takes_256_colours_as_fish_term256_or_term_says() {
        let _serial = serial();
        test_init();
        let _kept = SettingsKept::now();
        let cases: [(Pairs, (bool, bool), &str); 4] = [
            (
                &[("fish_term256", "1"), ("COLORTERM", "truecolor")],
                (true, true),
                "term-support: 256-color support determined by $fish_term256: true",
            ),
            (
                &[("fish_term256", "0"), ("fish_term24bit", "0")],
                (false, false),
                "term-support: 256-color support determined by $fish_term256: false",
            ),
            (
                &[("TERM", "xterm-16color")],
                (false, false),
                "term-support: True-color support disabled",
            ),
            (
                &[("TERM", "xterm-256color")],
                (true, true),
                "term-support: True-color support enabled",
            ),
        ];
        for (pairs, colours, logged) in cases {
            let log = TerminalSupportLogged::start();
            update_colour_support(&variables(pairs));
            let text = log.text();
            drop(log);
            let support = colour_support();
            assert_eq!(
                (support.term_256color, support.term_24bit),
                colours,
                "{pairs:?}"
            );
            assert!(text.contains(logged), "{pairs:?}: {text}");
        }
    }

    /// Verifies: REQ-SHELL-106. Technique: partition (`TERM` unset, dumb,
    /// each monochrome terminal, and a colour one, inside Midnight Commander
    /// too). Oracle: fish 4.10.0's behaviour (`dumb` is a dumb terminal;
    /// `ansi-m`, `linux-m` and `xterm-mono` draw greys alone; `MC_SID` turns
    /// on the screen's workaround, whose drawing the screen's own test shows,
    /// and changes neither).
    #[test]
    fn term_says_whether_the_terminal_is_dumb_or_draws_greys_alone() {
        let _serial = serial();
        test_init();
        let _kept = SettingsKept::now();
        let cases: [(Pairs, bool, bool); 7] = [
            (&[], false, false),
            (&[("TERM", "dumb")], true, false),
            (&[("TERM", "xterm-256color"), ("MC_SID", "1")], false, false),
            (&[("TERM", "ansi-m")], false, true),
            (&[("TERM", "linux-m")], false, true),
            (&[("TERM", "xterm-mono")], false, true),
            (&[("TERM", "xterm-256color")], false, false),
        ];
        for (pairs, dumb, monochrome) in cases {
            init_terminal(&variables(pairs));
            assert_eq!(
                (IS_DUMB.load(), ONLY_GRAYSCALE.load()),
                (dumb, monochrome),
                "{pairs:?}"
            );
        }
    }

    /// Verifies: REQ-SHELL-465. Technique: partition (no locale variable,
    /// and each one that could choose the numeric form, named a locale whose
    /// numbers differ from the English form: `de_DE.UTF-8` writes 1.234 and
    /// 2,5). Oracle: specification (D-20261227-1936-3; the coordinator's
    /// ruling of 2026-12-30 on D-20261229-2100-4: the decimal sign is the
    /// point, digits grouped by three with a comma where the `'` flag asks).
    ///
    /// No locale variable has a handler, so what `printf` writes stays in
    /// the one English form whatever they say.
    #[test]
    fn printf_writes_its_numbers_in_the_english_form_whatever_a_locale_variable_says() {
        for variable in ["", "LC_NUMERIC", "LC_ALL", "LANG"] {
            let (set, unset) = if variable.is_empty() {
                (String::new(), String::new())
            } else {
                (
                    format!("set -gx {variable} de_DE.UTF-8; "),
                    format!("; set -eg {variable}"),
                )
            };
            let script = format!(
                "{set}printf \"%'d|%d|%'.1f|%.2f|%e\" 1234567 1234567 1234567.5 3.5 4.56{unset}"
            );
            let ran = ran(&script);
            assert_eq!(
                (ran.output.as_str(), ran.errors.as_str(), ran.status),
                ("1,234,567|1234567|1,234,567.5|3.50|4.560000e+00", "", 0),
                "{script}"
            );
        }
    }
}
