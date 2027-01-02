// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-30 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/env_dispatch.rs`; the process environment left
//! unchanged, the time zone's handler, the message catalogue's update and
//! the numeric and time locale variables' handling cut, the table's handlers
//! typed in place of its macro, and its names, documentation and lints by
//! atomos's rules.
//!
//! What the Shell does when one of the variables it watches changes: a table
//! from each watched variable's name to its handler, which the environment
//! calls on every change ([`env_dispatch_var_change`]), and the handlers run
//! once at the start ([`env_dispatch_init`]).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, PoisonError};

use atomos_aosh_wcstringutil::{bool_from_string, string_prefixes_string};

use crate::common::init_special_chars_once;
use crate::complete::complete_invalidate_path;
use crate::env::{
    DEFAULT_READ_BYTE_LIMIT, EnvMode, EnvStack, EnvVar, Environment as _, READ_BYTE_LIMIT,
};
use crate::flog::flog;
use crate::function;
use crate::input::{update_wait_on_escape_ms, update_wait_on_sequence_key_ms};
use crate::locale::{LOCALE_LOCK, set_libc_locales};
use crate::prelude::*;
use crate::reader::{
    CursorEndMode, CursorSelectionMode, reader_change_cursor_end_mode,
    reader_change_cursor_selection_mode, reader_change_history, reader_current_data,
    reader_schedule_prompt_repaint, reader_set_autosuggestion_enabled, reader_set_transient_prompt,
};
use crate::screen::{IS_DUMB, ONLY_GRAYSCALE, screen_set_midnight_commander_hack};
use crate::terminal::ColourSupport;
use crate::wutil::fish_wcstoi;

/// The locale variables whose change sets the C library's locale again:
/// those that choose the categories the Shell sets (`LC_CTYPE`,
/// `LC_MESSAGES`, through `LC_ALL` and `LANG`), and the C library's own
/// (`LANGUAGE`, `LOCPATH`). `LC_NUMERIC` and `LC_TIME` are none of them:
/// nothing of the Shell's reads those categories (`locale.rs`).
const LOCALE_VARIABLES: [&wstr; 6] = [
    L!("LANG"),
    L!("LANGUAGE"),
    L!("LC_ALL"),
    L!("LC_CTYPE"),
    L!("LC_MESSAGES"),
    L!("LOCPATH"),
];

/// Whether to use `posix_spawn()` when possible.
static USE_POSIX_SPAWN: AtomicBool = AtomicBool::new(false);

/// The variable dispatch table.
static VAR_DISPATCH_TABLE: LazyLock<VarDispatchTable> = LazyLock::new(|| {
    let mut table = VarDispatchTable::default();

    for name in LOCALE_VARIABLES {
        table.add(name, Handler::Plain(handle_locale_change));
    }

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
});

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
        && let Some(data) = reader_current_data()
        && (string_prefixes_string(L!("fish_color_"), key)
            // TODO Don't re-exec prompt when only a pager colour changed.
            || string_prefixes_string(L!("fish_pager_color_"), key))
    {
        data.schedule_prompt_repaint();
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

/// Sets the C library's locale again from the locale variables.
fn handle_locale_change(vars: &EnvStack) {
    init_locale(vars);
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
    init_locale(vars);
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

/// Sets the C library's locale from the locale variables, under
/// [`LOCALE_LOCK`].
fn init_locale(vars: &EnvStack) {
    let _guard = LOCALE_LOCK.lock().unwrap_or_else(PoisonError::into_inner);

    for var_name in LOCALE_VARIABLES {
        let var = vars
            .getf_unless_empty(var_name, EnvMode::EXPORTED)
            .map(|v| v.as_string());
        // The process environment is not changed (the coordinator's ruling
        // 3 of 2026-12-29 on aoshm7): an exported locale variable reaches a
        // child through `envp`, and the Shell's own messages are English.
        if let Some(value) = var {
            flog!(env_locale, "locale var", var_name, "=", value);
        } else {
            flog!(env_locale, "locale var", var_name, "is missing or empty");
        }
    }

    // SAFETY: the precondition of `set_libc_locales`: LOCALE_LOCK is held.
    if !unsafe {
        set_libc_locales(/*log_ok=*/ true)
    } {
        flog!(env_locale, "user has an invalid locale configured");
    }
}

/// Whether the Shell starts a process by `posix_spawn()` where it can
/// (`$fish_use_posix_spawn`); the executor asks it for each process.
#[must_use]
pub fn use_posix_spawn() -> bool {
    USE_POSIX_SPAWN.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::{LOCALE_VARIABLES, VAR_DISPATCH_TABLE};
    use crate::prelude::*;

    /// Verifies: REQ-SHELL-466. Technique: partition. Oracle: specification.
    ///
    /// A change of a variable that names the character classification or
    /// the messages' locale sets the locale anew; one of `LC_NUMERIC` or
    /// `LC_TIME`, whose categories nothing of the Shell's reads, does not.
    #[test]
    fn the_locale_is_set_anew_for_its_character_and_message_variables_alone() {
        let watched = |name: &wstr| VAR_DISPATCH_TABLE.table.contains_key(name);
        for name in LOCALE_VARIABLES {
            assert!(watched(name), "{name}");
        }
        for name in [L!("LC_NUMERIC"), L!("LC_TIME")] {
            assert!(!watched(name), "{name}");
        }
    }
}
