// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/reader/mod.rs`, `src/reader/reader.rs`; its parts
//! split into modules by concern, its unsafe code replaced, its messages
//! English only and its tests added.
//!
//! Functions for reading data from standard input and passing it to the parser. Where standard
//! input is a keyboard, the reader supplies a kill ring, the history, syntax highlighting, tab
//! completion and various other interactive features.
//!
//! Internally, the interactive functions rely on the functions of the input library
//! (`crate::input`) to read individual characters of input.
//!
//! A token search is handled incrementally. Actual searches are only done when searching
//! backwards, since the previous results are saved. The last search position is remembered, and
//! a new search continues from it. All search results are saved in the list `search_prev`. When
//! the user searches forwards, that is presses Alt-Down, the list is consulted for the previous
//! search result, and later backward searches are also handled by consulting the list until its
//! end is reached, at which point regular searching starts again.
//!
//! In general, interactive reads work with the terminal's protocols (CSI u and others) enabled;
//! these are disabled before calling out to fish script, wildcards or completions. Note that the
//! CSI u protocol keeps Control-C from generating `SIGINT`, so failing to disable the protocols
//! would prevent the cancellation of wildcard expansion and the like.
//!
//! This module holds the reader's state (`ReaderData`) and the entry points the rest of the
//! shell calls. Its submodules hold the parts of the line editor:
//!
//! - `abbreviation`: expanding abbreviations (`abbr`) at the cursor.
//! - `autosuggestion`: computing an autosuggestion from the history and from completions on a
//!   background thread, keeping it across edits, and accepting it in whole or in part.
//! - `commands`: the readline commands, each bound to a key by `bind`, applied to the reader's
//!   state.
//! - `completion`: tab completion, computing completions and applying one to the command line.
//! - `highlighting`: syntax highlighting of the command line, computed on a background thread.
//! - `history_pager`: the history pager, searching the history into the pager.
//! - `history_search`: the reader's history search.
//! - `input`: the reader's implementation of `InputEventQueuer`.
//! - `iothreads`: the thread pool for the reader's operations that might block, such as file
//!   I/O or completions, and the debouncers that hand their results back.
//! - `line`: the command line's state, its two editable lines (the command line and the pager's
//!   search field), the cursor, the kill ring's use, undo and redo, and moving by words and
//!   brackets.
//! - `paging`: the completion pager's state as the reader holds it, its selection and the
//!   command line it changes.
//! - `prompt`: the prompts and the terminal's title, running `fish_prompt`, `fish_right_prompt`,
//!   `fish_mode_prompt` and `fish_title`.
//! - `readline`: the read loop, reading one line with its bindings, executing it, and deciding
//!   when the loop ends.
//! - `rendering`: what the reader draws, the layout of the prompt, the command line and the
//!   autosuggestion, the repaint decision and the flash of the line.
//! - `stack`: the stack of the readers that are reading, and `Reader`, the one access to the
//!   reader that reads, with the parser it runs fish script on.
//! - `terminal_modes`: the terminal's modes, the shell's own while it reads, the modes it hands
//!   to the programs it runs, and the terminal's process group.
//! - `word_motion`: the word boundaries that moving and deleting by words stop at.

mod abbreviation;
mod autosuggestion;
mod commands;
mod completion;
mod editing;
mod highlighting;
mod history_pager;
mod history_search;
mod input;
mod iothreads;
mod line;
mod paging;
mod prompt;
mod readline;
mod rendering;
mod stack;
mod terminal_modes;
mod word_motion;

use std::{
    cmp,
    num::NonZeroUsize,
    ops::{DerefMut, Range},
    os::fd::RawFd,
    sync::{
        Arc, LazyLock, Mutex, MutexGuard, OnceLock,
        atomic::{AtomicI32, AtomicU8, AtomicU32, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use atomos_aosh_common::{ScopeGuard, restore_term_foreground_process_group_for_exit};
use atomos_aosh_feature_flags::FeatureFlag;
use atomos_aosh_sys::reader::terminal_attributes;
use atomos_aosh_widestring::{UTF8_BOM_WCHAR, bytes2wcstring};
use libc::{SIGINT, STDERR_FILENO, STDIN_FILENO, STDOUT_FILENO};
use nix::{errno::Errno, unistd::tcgetpgrp};
use nix::{
    sys::termios::{self, Termios, tcgetattr},
    unistd::getpgrp,
};

use self::autosuggestion::Autosuggestion;
use self::line::AutosuggestionUpdate;
use self::readline::query_capabilities_via_dcs;
use self::readline::reader_run_command;
use self::stack::{Held, ReaderStack, Refusal};
use self::terminal_modes::reader_interactive_init;
use self::terminal_modes::term_donate;
use self::terminal_modes::term_fix_external_modes;
use self::terminal_modes::term_fix_shell_modes;
use self::{history_search::ReaderHistorySearch, iothreads::Debouncers};
use crate::{
    builtins::{ErrorCode, STATUS_CMD_ERROR},
    common::{get_program_name, shell_modes},
    editable_line::{EditableLine, line_at_cursor},
    env::{EnvMode, Environment},
    env_dispatch::{
        MIDNIGHT_COMMANDER_SID, handle_emoji_width, handle_fish_cursor_end_mode_change,
        handle_fish_cursor_selection_mode_change,
    },
    event,
    fds::make_fd_blocking,
    flog::{flog, flogf},
    function,
    global_safety::RelaxedAtomicBool,
    highlight::HighlightSpec,
    history::{History, HistoryId, MemoryHistoryId, history_id},
    input::InputEventQueuerExt as _,
    input::{
        CharEvent, ImplicitEvent, InputData, InputEventQueue, InputEventQueuer as _,
        LONG_READ_TIMEOUT, QueryResponse, QueryResultEvent, ReadlineCmd, TerminalQuery, stop_query,
    },
    io::IoChain,
    nix::isatty,
    pager::{PageRendering, Pager},
    panic::AT_EXIT,
    parse_constants::SourceRange,
    parser::{BlockType, Parser, ParserEnvSetMode},
    prelude::*,
    proc::{hup_jobs, is_interactive_session},
    screen::{Screen, is_dumb},
    signal::{signal_clear_cancel, signal_set_handlers_once},
    terminal::{
        BufferedOutputter, Outputter,
        TerminalCommand::{
            DecsetShowCursor, Osc133CommandFinished, Osc133CommandStart, QueryBackgroundColour,
            QueryKittyKeyboardProgressiveEnhancements, QueryPrimaryDeviceAttribute, QueryXtversion,
        },
    },
    termsize::{termsize_last, termsize_update},
    threads::assert_is_main_thread,
    tty_handoff::{TtyHandoff, deactivate_tty_protocols, initialise_tty_protocols},
    wutil::fstat,
};

pub use self::abbreviation::reader_expand_abbreviation_at_cursor;
pub use self::completion::completion_apply_to_command_line;
pub(crate) use self::completion::get_quote;
pub(crate) use self::completion::is_backslashed;
pub use self::prompt::reader_write_title;
pub use self::readline::check_exit_loop_maybe_warning;
pub use self::rendering::reader_save_screen_state;
pub use self::stack::Reader;
pub use self::terminal_modes::fish_is_unwinding_for_exit;
pub use self::terminal_modes::set_shell_modes;
pub use self::terminal_modes::set_shell_modes_temporarily;
pub use self::terminal_modes::term_copy_modes;

/// A description of where fish is in the process of exiting.
#[repr(u8)]
enum ExitState {
    /// fish is not exiting.
    None,
    /// fish intends to exit, and is running handlers like `fish_exit`.
    RunningHandlers,
    /// fish is finished running handlers and no more fish script may be run.
    FinishedHandlers,
}

impl ExitState {
    /// The state `EXIT_STATE` holds as `value`: each state is stored as its
    /// discriminant, and nothing else is ever stored.
    fn of(value: u8) -> Self {
        if value == Self::RunningHandlers as u8 {
            Self::RunningHandlers
        } else if value == Self::FinishedHandlers as u8 {
            Self::FinishedHandlers
        } else {
            Self::None
        }
    }
}

/// Where the shell is in exiting, an `ExitState` stored as its discriminant.
static EXIT_STATE: AtomicU8 = AtomicU8::new(ExitState::None as u8);

/// Terminal modes of all zeroes -- every flag off, every control character
/// unset -- which the shell's modes hold until the terminal's are read.
fn zeroed_termios() -> Termios {
    libc::termios {
        c_iflag: 0,
        c_oflag: 0,
        c_cflag: 0,
        c_lflag: 0,
        c_line: 0,
        c_cc: [0; libc::NCCS],
        c_ispeed: 0,
        c_ospeed: 0,
    }
    .into()
}

/// The terminal modes the shell sets while it reads interactively. `reader_init` derives them
/// from the terminal's modes at startup; `crate::common::shell_modes` locks them for the code
/// that sets or changes them.
pub static SHELL_MODES: LazyLock<Mutex<Termios>> = LazyLock::new(|| Mutex::new(zeroed_termios()));

/// The valid terminal modes on startup.
static TERMINAL_MODE_ON_STARTUP: OnceLock<libc::termios> = OnceLock::new();

/// Mode we use to execute programs.
static TTY_MODES_FOR_EXTERNAL_CMDS: LazyLock<Mutex<Termios>> =
    LazyLock::new(|| Mutex::new(zeroed_termios()));

/// How many times the interactive read loop has read a command; see `reader_run_count`.
static RUN_COUNT: AtomicU64 = AtomicU64::new(0);

/// How many interactive commands have produced a status; see `reader_status_count`.
static STATUS_COUNT: AtomicU64 = AtomicU64::new(0);

/// This variable is set to a signal by the signal handler when Control-C is pressed.
static INTERRUPTED: AtomicI32 = AtomicI32::new(0);

/// Stores the signal (`SIGHUP` or `SIGTERM`) that should cause fish to exit, or 0 if none.
/// Set from a signal handler.
static EXIT_SIGNAL: AtomicI32 = AtomicI32::new(0);

/// The terminal modes standard input had when the reader was initialised, or none where they
/// could not be read (standard input is not a terminal) or the reader is not initialised yet.
/// The shell restores them as it exits, and the key decoder reads the erase character from them.
pub fn get_terminal_mode_on_startup() -> Option<&'static libc::termios> {
    TERMINAL_MODE_ON_STARTUP.get()
}

/// A singleton snapshot of the reader state. This is factored out for thread-safety reasons:
/// it may be fetched on a background thread.
fn commandline_state_snapshot() -> MutexGuard<'static, CommandlineState> {
    static STATE: Mutex<CommandlineState> = Mutex::new(CommandlineState::new());
    STATE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The error number of an error the C library set.
#[expect(
    clippy::needless_pass_by_value,
    reason = "it is handed to `map_err`, which hands the error over by value"
)]
fn errno_of(error: std::io::Error) -> Errno {
    Errno::from_raw(error.raw_os_error().unwrap_or_default())
}

/// Any time the contents of a buffer changes, we update the generation count. This allows for our
/// background threads to notice it and skip doing work that they would otherwise have to do.
static GENERATION: AtomicU32 = AtomicU32::new(0);

/// Points the standard streams whose terminal is gone at `/dev/null`, once, after a `SIGHUP`.
fn redirect_tty_after_sighup() {
    use std::fs::OpenOptions;

    // If we have received SIGHUP, redirect the tty to avoid a user script triggering SIGTTIN or
    // SIGTTOU. The caller checks reader_exit_signal() == SIGHUP before calling this.
    static TTY_REDIRECTED: RelaxedAtomicBool = RelaxedAtomicBool::new(false);
    if TTY_REDIRECTED.swap(true) {
        return;
    }
    // dup2 all ENOTTY / EIOs to /dev/null.
    let Ok(devnull) = OpenOptions::new().read(true).write(true).open("/dev/null") else {
        return;
    };
    let lost = |descriptor: RawFd| {
        matches!(
            terminal_attributes(descriptor).map_err(errno_of),
            Err(Errno::EIO | Errno::ENOTTY)
        )
    };
    // A stream that stays as it was only leaves its terminal's errors in place.
    if lost(STDIN_FILENO) {
        _ = nix::unistd::dup2_stdin(&devnull);
    }
    if lost(STDOUT_FILENO) {
        _ = nix::unistd::dup2_stdout(&devnull);
    }
    if lost(STDERR_FILENO) {
        _ = nix::unistd::dup2_stderr(&devnull);
    }
}

/// Whether the shell may send the terminal queries and wait for their answers: the feature is
/// on, the terminal is not dumb, it is not Midnight Commander's, and standard output is a
/// terminal.
fn querying_allowed(vars: &dyn Environment) -> bool {
    atomos_aosh_feature_flags::feature_test(FeatureFlag::QueryTerm)
        && !is_dumb()
        && {
            // TODO(term-workaround)
            vars.get(MIDNIGHT_COMMANDER_SID).is_none()
        }
        && {
            // Could use /dev/tty in future.
            isatty(STDOUT_FILENO)
        }
}

/// What `terminal_init` learnt from the terminal, which the first reader takes over.
pub(crate) struct TerminalInitResult {
    /// The queue that read the terminal's answers, holding any input events that arrived with
    /// them, and the timeout for later queries.
    pub(crate) input_queue: InputEventQueue,
    /// The background colour the terminal reported, or none where it did not answer.
    pub(crate) background_colour: Option<crate::input::BackgroundColour>,
}

impl std::fmt::Debug for TerminalInitResult {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TerminalInitResult")
            .field("background_colour", &self.background_colour)
            .finish_non_exhaustive()
    }
}

/// Initialises the terminal on `inputfd` for interactive reading: sets the shell's modes, sends
/// the terminal its queries (keyboard protocol, version, background colour, capabilities) where
/// querying is allowed, and reads the answers until the one to the last query. The terminal's
/// protocols are enabled as this returns.
///
/// The first reader pushed calls this, so that it starts with what the terminal told.
///
/// # Panics
///
/// Panics if `inputfd` is not a terminal.
pub(crate) fn terminal_init(vars: &dyn Environment, inputfd: RawFd) -> TerminalInitResult {
    assert!(isatty(inputfd));
    reader_interactive_init();

    let mut input_queue = InputEventQueue::new(inputfd, Some(LONG_READ_TIMEOUT));

    let _init_tty_metadata = ScopeGuard::new((), |()| {
        initialise_tty_protocols(vars);
    });

    if !querying_allowed(vars) {
        return TerminalInitResult {
            input_queue,
            background_colour: None,
        };
    }

    set_shell_modes(inputfd, "initial query");
    write_initial_queries(vars);
    input_queue
        .blocking_query_mut()
        .replace(TerminalQuery::Initial);

    let background_colour = read_initial_query_answers(&mut input_queue);

    stop_query(input_queue.blocking_query_mut());

    let input_data = input_queue.get_input_data();
    // We blocked execution of code and mappings so input function args must be empty.
    assert_eq!(input_data.input_function_args, [] as [char; 0]);
    assert_eq!(input_data.event_storage, [] as [CharEvent; 0]);
    // N.B We might drop bracketed paste data here but that's unlikely since we didn't ask for
    // it yet.
    flogf!(
        reader,
        "Returning %u pending input events",
        input_data.queue.len()
    );

    TerminalInitResult {
        input_queue,
        background_colour,
    }
}

/// Sends the terminal the queries of the shell's start, the Primary Device Attribute query last:
/// the answer to it ends the wait for the others.
fn write_initial_queries(vars: &dyn Environment) {
    let mut out = BufferedOutputter::new(Outputter::stdoutput());
    // Query for kitty keyboard protocol support.
    out.write_command(QueryKittyKeyboardProgressiveEnhancements);
    out.write_command(QueryXtversion);
    out.write_command(QueryBackgroundColour);
    query_capabilities_via_dcs(&mut out, vars);
    out.write_command(QueryPrimaryDeviceAttribute);
}

/// Reads the terminal's answers to the initial queries until the answer to the last one, a
/// timeout, an interrupt or the shell's exit, and returns the first background colour the
/// terminal reported.
fn read_initial_query_answers(
    input_queue: &mut InputEventQueue,
) -> Option<crate::input::BackgroundColour> {
    use CharEvent::{Command, Implicit, Key, Readline};
    use ImplicitEvent::{CheckExit, Eof};
    use QueryResultEvent::{Interrupted, Response, Timeout};

    let mut background_colour = None;
    while !check_exit_loop_maybe_warning(None) {
        match input_queue.readch() {
            Implicit(Eof) => signal_safe_reader_set_exit_signal(libc::SIGHUP),
            Implicit(CheckExit) => {}
            CharEvent::QueryResult(Response(QueryResponse::PrimaryDeviceAttribute)) => {
                break;
            }
            CharEvent::QueryResult(Response(QueryResponse::BackgroundColour(colour))) => {
                if background_colour.is_none() {
                    background_colour = Some(colour);
                }
            }
            CharEvent::QueryResult(Response(QueryResponse::CursorPosition(_))) => (),
            CharEvent::QueryResult(Timeout) => {
                warn_of_initial_query_timeout();
                input_queue
                    .get_input_data_mut()
                    .blocking_query_timeout
                    .replace(Duration::from_millis(30));
                break;
            }
            CharEvent::QueryResult(Interrupted) => break,
            Key(_) | Readline(_) | Command(_) | Implicit(_) => unreachable!(
                "while the initial query blocks, the input queue holds back keys, commands and \
                 implicit events other than an end of file or an exit check"
            ),
        }
    }
    background_colour
}

/// Warns that the terminal did not answer the Primary Device Attribute query in time, so that
/// this shell no longer waits for answers.
fn warn_of_initial_query_timeout() {
    let program = get_program_name();
    flog!(
        warning,
        sprintf!(
            "%s could not read response to Primary Device Attribute query after waiting for %d seconds. \
            This is often due to a missing feature in your terminal. \
            This %s process will no longer wait for outstanding queries, \
            which disables some optional features.",
            program,
            LONG_READ_TIMEOUT.as_secs(),
            program
        ),
    );
}

/// The stack of the readers that are reading, the newest on top, which the
/// main thread alone touches: kept per thread, and leaked so that it lives
/// as long as the thread does (a test's thread is a main thread of its own).
///
/// A reader on it is reached only by a hold (the `stack` module): the reader
/// that reads holds itself and lends itself back while it runs fish script,
/// so that the builtins the script runs (`commandline`, `read`) and the
/// handlers of the variables it sets hold it in turn; a reader is popped
/// once no hold is on it (`reader_pop`, the guard of `fake_scoped_reader`).
fn reader_data_stack() -> &'static ReaderStack<ReaderData> {
    thread_local! {
        static READER_DATA_STACK: &'static ReaderStack<ReaderData> =
            Box::leak(Box::new(ReaderStack::new()));
    }
    assert_is_main_thread();
    READER_DATA_STACK.with(|stack| *stack)
}

/// Holds the newest reader's state, for the code a reader runs.
///
/// # Errors
///
/// `Refusal::Empty` where no reader reads; `Refusal::InUse` where the newest
/// reader is held and not lent, which its holder's own code alone can see:
/// whatever a reader runs, it runs lent.
fn current_reader_data() -> Result<Held<'static, ReaderData>, Refusal> {
    let held = reader_data_stack().hold_top();
    if held.as_ref().err() == Some(&Refusal::InUse) {
        flog!(
            reader,
            "The reader that reads was asked for while its holder held it, not lent: refused"
        );
    }
    held
}

/// Whether a reader that ends on an interrupt is reading: the interactive
/// one, or a `read` inside it. `status` asks it, in fish script, which runs
/// while every reader below it is lent.
#[must_use]
pub fn reader_in_interactive_read() -> bool {
    reader_data_stack()
        .any(|reader| reader.conf.exit_on_interrupt)
        .unwrap_or(false)
}

/// Add a new reader to the reader stack, reading from `conf.inputfd` with the history
/// `history_id`, and return it with `parser`, held. The first reader the parser pushes initialises
/// the terminal for interactive use (see `terminal_init`). Pop it with `reader_pop` once the
/// returned reader has dropped.
///
/// # Panics
///
/// Panics if called off the main thread, or if this is the parser's first reader and its input
/// is not a terminal or the parser already holds a query timeout.
pub fn reader_push(parser: &mut Parser, history_id: HistoryId, conf: ReaderConfig) -> Reader<'_> {
    assert_is_main_thread();
    let inputfd = conf.inputfd;
    let input_data = if parser.interactive_initialised {
        InputData::new(inputfd, parser.blocking_query_timeout)
    } else {
        initialise_interactive_parser(parser, inputfd)
    };
    let history = History::new(history_id);
    history.resolve_pending();
    let data = ReaderData::new(input_data, history, conf, reader_data_stack().is_empty());
    let mut data = reader_data_stack().push(data);
    data.command_line_changed(EditableLineTag::Commandline, AutosuggestionUpdate::Remove);
    let mut reader = Reader::new(data, parser);
    // TODO Handle other things in src/env_dispatch.rs
    // The handlers reach the reader through the stack, which lends it to them.
    reader.with_parser(|parser| {
        handle_fish_cursor_selection_mode_change(parser.vars());
        handle_fish_cursor_end_mode_change(parser.vars());
    });
    reader
}

/// Initialises the terminal for the parser's first reader, reading from `inputfd`, and sets the
/// variables that come with an interactive parser; returns the input data the terminal's
/// initialisation read, for the reader to start with.
fn initialise_interactive_parser(parser: &mut Parser, inputfd: RawFd) -> InputData {
    parser.interactive_initialised = true;
    let TerminalInitResult {
        mut input_queue,
        background_colour,
    } = terminal_init(parser.vars(), inputfd);
    let input_data = input_queue.get_input_data_mut();
    handle_emoji_width(parser.vars());

    // Provide value for `status current-command`
    // The program's name, as its messages say it (none set in the crate's
    // tests, which start no program).
    let program = crate::common::PROGRAM_NAME
        .get()
        .copied()
        .unwrap_or(L!("aosh"));
    parser.libdata_mut().status_vars.command = program.to_owned();
    // Also provide a value for the deprecated fish 2.0 $_ variable
    parser.set_one(
        L!("_"),
        ParserEnvSetMode::new(EnvMode::GLOBAL),
        program.to_owned(),
    );
    assert!(parser.blocking_query_timeout.is_none());
    parser.blocking_query_timeout = input_data.blocking_query_timeout;
    parser.set_colour_theme(background_colour.as_ref());
    std::mem::take(input_data)
}

/// Return to previous reader environment.
///
/// # Panics
///
/// Panics if called off the main thread, if no reader was pushed, or if the reader on top is
/// still held (its `Reader` has not dropped).
pub fn reader_pop() {
    assert_is_main_thread();
    let Ok(popped) = reader_data_stack().pop() else {
        unreachable!(
            "each reader_pop follows the reader_push of the reader it pops, after its hold ended"
        );
    };
    drop(popped);
    match current_reader_data() {
        Ok(mut new_reader) => new_reader
            .screen
            .reset_abandoning_line(Some(termsize_last().width())),
        Err(Refusal::Empty) => {
            Outputter::stdoutput().borrow_mut().reset_text_face();
            *commandline_state_snapshot() = CommandlineState::new();
        }
        // The reader below is held by the code that pushed and popped the
        // one above it without lending it, which draws it anew itself.
        Err(Refusal::InUse) => {}
    }
}

/// Pushes a reader that reads no input and keeps its history in memory alone, for code that
/// needs a reader without a terminal (the parser's tests), and holds it. The reader is popped
/// when the returned guard drops.
///
/// # Panics
///
/// Panics if called off the main thread.
pub fn fake_scoped_reader(parser: &mut Parser) -> impl DerefMut<Target = Reader<'_>> + '_ {
    let inputfd = -1;
    let conf = ReaderConfig {
        inputfd,
        ..Default::default()
    };
    let history = History::new(HistoryId::Memory(MemoryHistoryId::PrivateMode));
    let input_data = InputData::new(inputfd, None);
    let top_level = reader_data_stack().is_empty();
    if top_level {
        // The first reader starts from an empty command line, as after
        // `reader_pop` of the last: whatever `commandline` wrote with no
        // reader (another test's line) would become this reader's.
        *commandline_state_snapshot() = CommandlineState::new();
    }
    let data = ReaderData::new(input_data, history, conf, top_level);
    let reader = Reader::new(reader_data_stack().push(data), parser);
    ScopeGuard::new(reader, |reader| {
        drop(reader);
        let Ok(popped) = reader_data_stack().pop() else {
            unreachable!("the guard pops the reader it pushed, whose hold has just ended");
        };
        drop(popped);
    })
}

/// Configuration that we provide to a reader.
#[derive(Debug, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each bool is an independent setting of the reader that its caller chooses"
)]
pub struct ReaderConfig {
    /// Left prompt command, typically `fish_prompt`.
    pub left_prompt_cmd: WString,

    /// Right prompt command, typically `fish_right_prompt`.
    pub right_prompt_cmd: WString,

    /// Name of the event to trigger once we're set up.
    pub event: &'static wstr,

    /// Whether tab completion is OK.
    pub complete_ok: bool,

    /// Whether to perform syntax highlighting.
    pub highlight_ok: bool,

    /// Whether to perform syntax checking before returning.
    pub syntax_check_ok: bool,

    /// Whether to allow autosuggestions.
    pub autosuggest_ok: bool,

    /// Whether to re-execute the prompt function before the final rendering.
    pub transient_prompt: bool,

    /// Whether to expand abbreviations.
    pub expand_abbrev_ok: bool,

    /// Whether to exit on interrupt (Control-C).
    pub exit_on_interrupt: bool,

    /// Whether the `read` builtin's prompt is empty: then the first prompt does not reset the
    /// line it starts on, and text already on it stays.
    pub read_prompt_str_is_empty: bool,

    /// If set, do not show what is typed.
    pub in_silent_mode: bool,

    /// The file descriptor to read from, by default standard input.
    pub inputfd: RawFd,
}

/// Snapshotted state from the reader.
#[derive(Clone, Default)]
pub struct CommandlineState {
    /// The command line's text, or empty if not interactive.
    pub text: WString,
    /// The position of the cursor, which may be as large as the length of `text`.
    pub cursor_pos: usize,
    /// The visual selection, or none if none.
    pub selection: Option<Range<usize>>,
    /// The current reader's history, or none if not interactive.
    pub history: Option<Arc<History>>,
    /// Whether the pager is visible.
    pub pager_mode: bool,
    /// Whether the pager already shows everything it can.
    pub pager_fully_disclosed: bool,
    /// The search field, if shown.
    pub search_field: Option<(WString, usize)>,
    /// Whether the pager is visible and its search is active.
    pub search_mode: bool,
}

impl CommandlineState {
    /// The state where no reader reads.
    const fn new() -> Self {
        Self {
            text: WString::new(),
            cursor_pos: 0,
            selection: None,
            history: None,
            pager_mode: false,
            pager_fully_disclosed: false,
            search_field: None,
            search_mode: false,
        }
    }
}

impl std::fmt::Debug for CommandlineState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CommandlineState")
            .field("text", &self.text)
            .field("cursor_pos", &self.cursor_pos)
            .field("selection", &self.selection)
            .field("pager_mode", &self.pager_mode)
            .field("pager_fully_disclosed", &self.pager_fully_disclosed)
            .field("search_field", &self.search_field)
            .field("search_mode", &self.search_mode)
            .finish_non_exhaustive()
    }
}

/// Strategy for determining how the selection behaves.
#[derive(Debug, PartialEq)]
pub enum CursorSelectionMode {
    /// The character at/after the cursor is excluded.
    /// This is most useful with a line cursor shape.
    Exclusive,
    /// The character at/after the cursor is included.
    /// This is most useful with a block or underscore cursor shape.
    Inclusive,
}

/// Whether the cursor may stand past the command line's last character, as
/// `fish_cursor_end_mode` sets it.
#[derive(Debug, PartialEq)]
pub enum CursorEndMode {
    /// The cursor stops on the last character.
    Exclusive,
    /// The cursor may stand one past the last character.
    Inclusive,
}

/// A mode for calling the `reader_kill` function.
enum Kill {
    /// In this mode, the new string is appended to the current contents of the kill buffer.
    Append,
    /// In this mode, the new string is prepended to the current contents of the kill buffer.
    Prepend,
}

/// The direction a jump to a character (`forward-jump`, `backward-jump` and the like) searches.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum JumpDirection {
    /// Towards the end of the line.
    Forward,
    /// Towards the start of the line.
    Backward,
}

/// Where a jump to a character stops, relative to the character it finds.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum JumpPrecision {
    /// Next to the character, short of it.
    Till,
    /// On the character.
    To,
}

/// What the last `complete` readline command did.
#[derive(Clone, Copy, PartialEq)]
enum CompletionAction {
    /// It showed the completions in the pager, as none was unique.
    ShownAmbiguous,
    /// It inserted the one unique completion into the command line.
    InsertedUnique,
}

/// The state used in a readline loop.
struct ReadlineLoopState {
    /// The last command that was executed.
    last_cmd: Option<ReadlineCmd>,

    /// If the last command was a yank, the length of yanking that occurred.
    yank_len: usize,

    /// If the last "complete" readline command has inserted text into the command line.
    completion_action: Option<CompletionAction>,

    /// Whether the loop has finished, due to reaching the character limit or through executing a
    /// command.
    finished: bool,

    /// Maximum number of characters to read.
    nchars: Option<NonZeroUsize>,
}

impl ReadlineLoopState {
    /// The state as a readline loop starts.
    fn new() -> Self {
        Self {
            last_cmd: None,
            yank_len: 0,
            completion_action: None,
            finished: false,
            nchars: None,
        }
    }
}

/// Data wrapping up the visual selection.
#[derive(Clone, Copy, PartialEq, Default)]
struct SelectionData {
    /// The position of the cursor when selection was initiated.
    begin: usize,

    /// The start and stop position of the current selection.
    start: usize,
    stop: usize,
}

/// A value-type struct representing a layout that can be rendered.
/// The intent is that everything we send to the screen is encapsulated in this struct.
#[derive(Clone, Default)]
struct LayoutData {
    /// Text of the command line.
    text: WString,

    /// The colours. This has the same length as `text`.
    colours: Vec<HighlightSpec>,

    /// Position of the cursor in the command line.
    position: usize,

    /// The cursor position in the pager search field.
    pager_search_field_position: Option<usize>,

    /// Visual selection of the command line, or none if none.
    selection: Option<SelectionData>,

    /// String containing the autosuggestion.
    autosuggestion: WString,

    /// The matching range of the command line from a history search. If non-empty, then highlight
    /// the range within the text.
    history_search_range: Option<SourceRange>,

    /// The result of evaluating the left, mode and right prompt commands.
    /// That is, this the text of the prompts, not the commands to produce them.
    left_prompt_buff: WString,
    mode_prompt_buff: WString,
    right_prompt_buff: WString,
}

/// Which of the reader's two editable lines an edit applies to.
#[derive(Debug, Clone, Copy, PartialEq)]
enum EditableLineTag {
    /// The command line.
    Commandline,
    /// The pager's search field.
    SearchField,
}

/// What made the most recent transient change to the command line.
#[derive(Clone, Copy, PartialEq)]
enum TransientEdit {
    /// A change of the pager's selection.
    Pager,
    /// A history search.
    HistorySearch,
}

/// A struct describing the state of the interactive reader. These states can be stacked, in case
/// `reader_readline` calls are nested. This happens when the `read` builtin is used.
/// `ReaderData` does not contain a `Parser`; by itself it cannot execute fish script.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each bool is an independent flag of the reader's state, set and read on its own"
)]
pub struct ReaderData {
    /// Configuration for the reader.
    conf: ReaderConfig,
    /// String containing the whole current commandline.
    command_line: EditableLine,
    /// Whether the most recent modification to the command line was done by either history search
    /// or a pager selection change. When this is true and another transient change is made, the
    /// old transient change will be removed from the undo history.
    command_line_transient_edit: Option<TransientEdit>,
    /// The most recent layout data sent to the screen.
    rendered_layout: LayoutData,
    /// The current autosuggestion.
    autosuggestion: Autosuggestion,
    /// A previously valid autosuggestion.
    saved_autosuggestion: Option<Autosuggestion>,
    /// Current pager.
    pager: Pager,
    /// The output of the pager.
    current_page_rendering: PageRendering,
    /// When backspacing, we temporarily suppress autosuggestions.
    suppress_autosuggestion: bool,

    /// HACK: A flag to reset the loop state from the outside.
    reset_loop_state: bool,

    /// Whether this is the first prompt.
    first_prompt: bool,

    /// The time when the last `flash` completed.
    last_flash: Option<Instant>,

    /// Whether flash autosuggestion.
    flash_autosuggestion: bool,

    /// The representation of the current screen contents.
    screen: Screen,

    /// Data associated with input events, which the reader's implementation of
    /// `InputEventQueuer` (in the `input` submodule) hands out.
    input_data: InputData,
    /// Whether a repaint is queued: readline commands that arrive meanwhile are queued behind it
    /// rather than run at once.
    queued_repaint: bool,
    /// The history.
    history: Arc<History>,
    /// The history search.
    history_search: ReaderHistorySearch,
    /// In-pager history search.
    history_pager: Option<Range<usize>>,

    /// The cursor selection mode.
    cursor_selection_mode: CursorSelectionMode,
    /// The cursor end mode.
    cursor_end_mode: CursorEndMode,

    /// The selection data. If this is not none, then we have an active selection.
    selection: Option<SelectionData>,

    /// The output of the last evaluation of the left prompt command.
    left_prompt_buff: WString,
    /// The output of the last evaluation of the mode prompt command.
    mode_prompt_buff: WString,
    /// The output of the last evaluation of the right prompt command.
    right_prompt_buff: WString,

    /// When navigating the pager, we modify the command line.
    /// This is the saved command line before modification.
    cycle_command_line: WString,
    /// The cursor position in the saved command line.
    cycle_cursor_pos: usize,

    /// If set, a key binding or the `exit` command has asked us to exit our read loop.
    exit_loop_requested: bool,
    /// If this is true, exit reader even if there are running jobs. This happens if we press e.g.
    /// Control-D twice.
    did_warn_for_bg_jobs: bool,
    /// The current contents of the top item in the kill ring.
    kill_item: WString,

    /// A flag which may be set to force re-execing all prompts and re-rendering.
    /// This may come about when a colour like `$fish_color_*` has changed.
    force_exec_prompt_and_repaint: bool,

    /// The target character of the last jump command.
    last_jump_target: Option<char>,
    /// The direction of the last jump command.
    last_jump_direction: JumpDirection,
    /// The precision of the last jump command.
    last_jump_precision: JumpPrecision,

    /// The text of the most recent asynchronous highlight request.
    /// If this differs from the text of the command line, then we must kick off a new request.
    in_flight_highlight_request: WString,
    /// The text of the most recent asynchronous autosuggestion request, as for highlighting.
    in_flight_autosuggest_request: WString,

    /// The state of the readline loop that runs, if one does.
    rls: Option<ReadlineLoopState>,

    /// Support for I/O threads associated with this reader state, including debouncers.
    debouncers: Debouncers,
}

impl std::fmt::Debug for ReaderData {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ReaderData")
            .field("conf", &self.conf)
            .finish_non_exhaustive()
    }
}

impl Reader<'_> {
    /// Return the variable set used for e.g. command duration.
    fn vars(&self) -> &dyn Environment {
        self.parser().vars()
    }

    /// Hands the results of the I/O threads' completed operations (autosuggestion, highlighting,
    /// history pager) to the reader; called when an I/O thread signals that one completed.
    pub(super) fn service_debounced_results(&mut self) {
        // Some iothread operation completed, indicating a debouncer has a new result.
        // Check all of them.
        if let Some(result) = self.debouncers.autosuggestions.take_result() {
            self.autosuggest_completed(result);
        }
        if let Some(result) = self.debouncers.highlight.take_result() {
            self.highlight_completed(result);
        }
        if let Some(callback) = self.debouncers.history_pager.take_result() {
            callback(self);
        }
    }
}

/// Read commands from `fd` until encountering the end of the file, and execute them.
/// The descriptor is not closed.
///
/// # Errors
///
/// Returns `STATUS_CMD_ERROR` where a non-interactive read cannot read or stat the file, or its
/// text fails to parse.
pub fn reader_read(parser: &mut Parser, fd: RawFd, io: &IoChain) -> Result<(), ErrorCode> {
    // If reader_read is called recursively through the '.' builtin, we need to preserve
    // is_interactive. This, and signal handler setup is handled by
    // proc_push_interactive/proc_pop_interactive.
    let interactive = (fd == STDIN_FILENO) && isatty(STDIN_FILENO);

    let _interactive_push = parser.push_scope(move |scope| scope.is_interactive = interactive);
    signal_set_handlers_once(interactive);

    let result = if interactive {
        read_i(parser);
        Ok(())
    } else {
        read_ni(parser, fd, io)
    };

    // If the exit command was called in a script, only exit the script, not the program.
    parser.libdata_mut().exit_current_script = false;

    result
}

/// Read interactively. Read input from stdin while providing editing facilities.
fn read_i(parser: &mut Parser) {
    assert_is_main_thread();
    let conf = interactive_reader_config(parser);

    let mut reader = reader_push(parser, history_id(parser.vars()), conf);
    reader.import_history_if_necessary();

    // Set up tty protocols. These should be enabled while we're reading interactively,
    // and disabled before we run fish script, wildcards, or completions. This is scoped.
    // Note this may be disabled within the loop, e.g. when running fish script bound to keys.
    let mut tty = TtyHandoff::new(reader_save_screen_state);

    while !check_exit_loop_maybe_warning(Some(&mut reader)) {
        RUN_COUNT.fetch_add(1, Ordering::Relaxed);

        let Some(command) = reader.readline(set_shell_modes_temporarily(reader.conf.inputfd), None)
        else {
            continue;
        };

        if command.is_empty() {
            continue;
        }

        run_interactive_command(&mut reader, &mut tty, command);

        let already_warned = reader.did_warn_for_bg_jobs;
        if check_exit_loop_maybe_warning(Some(&mut reader)) {
            break;
        }
        if already_warned {
            // We had previously warned the user and they ran another command.
            // Reset the warning.
            reader.did_warn_for_bg_jobs = false;
        }
    }
    let parser = reader.into_parser();
    reader_pop();
    finish_interactive_reading(parser);
}

/// The configuration of the interactive reader: the prompts (the debugger's where the parser
/// stopped at a breakpoint), and every interactive feature on.
fn interactive_reader_config(parser: &mut Parser) -> ReaderConfig {
    let mut conf = ReaderConfig {
        event: L!("fish_prompt"),
        complete_ok: true,
        highlight_ok: true,
        syntax_check_ok: true,
        expand_abbrev_ok: true,
        autosuggest_ok: check_bool_var(parser.vars(), L!("fish_autosuggestion_enabled"), true),
        transient_prompt: check_bool_var(parser.vars(), L!("fish_transient_prompt"), false),
        ..Default::default()
    };

    if parser.is_breakpoint() && function::exists(DEBUG_PROMPT_FUNCTION_NAME, parser) {
        conf.left_prompt_cmd = DEBUG_PROMPT_FUNCTION_NAME.to_owned();
        conf.right_prompt_cmd.clear();
    } else {
        conf.left_prompt_cmd = LEFT_PROMPT_FUNCTION_NAME.to_owned();
        conf.right_prompt_cmd = RIGHT_PROMPT_FUNCTION_NAME.to_owned();
    }
    conf
}

/// Executes one command the interactive reader read, with the terminal's protocols disabled,
/// firing `fish_preexec` before it and `fish_postexec` after it.
fn run_interactive_command(reader: &mut Reader<'_>, tty: &mut TtyHandoff, command: WString) {
    // Got a command. Disable tty protocols while we execute it.
    reader.lend(|| tty.disable_tty_protocols());
    reader.clear(EditableLineTag::Commandline);
    reader.update_buff_pos(EditableLineTag::Commandline, None);
    BufferedOutputter::new(Outputter::stdoutput()).write_command(Osc133CommandStart(&command));
    let (eval_result, exit_requested) = reader.with_parser(|parser| {
        event::fire_generic(parser, L!("fish_preexec").to_owned(), vec![command.clone()]);
        let eval_result = reader_run_command(parser, &command);
        signal_clear_cancel();
        // If the command requested an exit, then process it now and clear it.
        let exit_requested = std::mem::take(&mut parser.libdata_mut().exit_current_script);
        (eval_result, exit_requested)
    });
    if !eval_result.no_status {
        STATUS_COUNT.fetch_add(1, Ordering::Relaxed);
    }
    reader.exit_loop_requested |= exit_requested;

    BufferedOutputter::new(Outputter::stdoutput()).write_command(Osc133CommandFinished {
        exit_status: reader.parser().last_status(),
    });
    reader.with_parser(|parser| {
        event::fire_generic(parser, L!("fish_postexec").to_owned(), vec![command]);
    });
    // Allow any pending history items to be returned in the history array.
    reader.history.resolve_pending();

    // Make cursor visible. Every even vaguely used terminal agrees on this sequence.
    reader.screen.write_command(DecsetShowCursor);
}

/// Ends interactive reading once its reader is popped: redirects the terminal after a `SIGHUP`,
/// and where no reader is left, fires `fish_exit` and hangs up the remaining jobs.
fn finish_interactive_reading(parser: &mut Parser) {
    // If we got SIGHUP, ensure the tty is redirected and release tty handoff without
    // trying to muck with protocols. SIGTERM does not redirect; the terminal is still valid.
    if reader_exit_signal() == libc::SIGHUP {
        redirect_tty_after_sighup();
    }

    // If we are the last reader, then kill remaining jobs before exiting.
    if reader_data_stack().is_empty() {
        // Send the exit event and then commit to not executing any more fish script.
        EXIT_STATE.store(ExitState::RunningHandlers as u8, Ordering::Relaxed);
        event::fire_generic(parser, L!("fish_exit").to_owned(), vec![]);
        EXIT_STATE.store(ExitState::FinishedHandlers as u8, Ordering::Relaxed);
        hup_jobs(parser.jobs());
    }
}

/// Read non-interactively. Read input from stdin without displaying the prompt, using syntax
/// highlighting. This is used for reading scripts and init files.
/// The file is not closed.
fn read_ni(parser: &mut Parser, fd: RawFd, io: &IoChain) -> Result<(), ErrorCode> {
    let metadata = match fstat(fd) {
        Ok(metadata) => metadata,
        Err(error) => {
            flog!(
                error,
                sprintf!("Unable to read input file: %s", error.to_string())
            );
            return Err(STATUS_CMD_ERROR);
        }
    };

    // FreeBSD allows read() on directories. Error explicitly in that case.
    // XXX: This can be triggered spuriously, so we'll not do that for stdin.
    // This can be seen e.g. with node's "spawn" api.
    if fd != STDIN_FILENO && metadata.is_dir() {
        flog!(
            error,
            sprintf!("Unable to read input file: %s", Errno::EISDIR.desc())
        );
        return Err(STATUS_CMD_ERROR);
    }

    // Read all data into a vec. The file's size is only the capacity's hint.
    let mut fd_contents = Vec::with_capacity(usize::try_from(metadata.len()).unwrap_or_default());
    loop {
        let mut buffer = [0_u8; 4096];

        match atomos_aosh_sys::reader::read(fd, &mut buffer).map_err(errno_of) {
            Ok(0) => {
                // EOF.
                break;
            }
            Ok(count) => {
                fd_contents.extend_from_slice(&buffer[..count]);
            }
            Err(error) => {
                // A read a signal interrupted is retried, and so is one that would have blocked,
                // once the descriptor is made blocking.
                let retried = error == nix::Error::EINTR
                    || ((error == nix::Error::EAGAIN || error == nix::Error::EWOULDBLOCK)
                        && make_fd_blocking(fd).is_ok());
                if !retried {
                    // Fatal error.
                    flog!(
                        error,
                        sprintf!("Unable to read input file: %s", error.desc())
                    );
                    return Err(STATUS_CMD_ERROR);
                }
            }
        }
    }

    let mut text = bytes2wcstring(&fd_contents);

    // Eagerly deallocate to save memory.
    drop(fd_contents);

    // Swallow a BOM (fish-shell issue 1518).
    if text.chars().next() == Some(UTF8_BOM_WCHAR) {
        text.remove(0);
    }

    match parser.eval_wstr(text, io, None, BlockType::Top) {
        Ok(_) => Ok(()),
        Err(message) => {
            eprintf!("%s", message);
            Err(STATUS_CMD_ERROR)
        }
    }
}

/// The input flags of software flow control (`IXON`, `IXOFF`), which the shell turns off by
/// default.
const FLOW_CONTROL_FLAGS: termios::InputFlags = {
    use termios::InputFlags;
    InputFlags::IXON.union(InputFlags::IXOFF)
};

/// Initialise the reader: record the terminal's modes at startup, derive from them the modes
/// for the programs the shell runs and the shell's own, and register `reader_deinit` to run at
/// the exit. With `will_restore_foreground_pgroup`, the exit hands the terminal back to the
/// process group that held it at startup.
///
/// # Panics
///
/// Panics if called off the main thread, or a second time.
pub fn reader_init(will_restore_foreground_pgroup: bool) {
    assert_is_main_thread();
    let terminal_mode_on_startup = match tcgetattr(std::io::stdin()) {
        Ok(modes) => {
            // Save the initial terminal mode.
            // TODO: rationalise behaviour if initial tcgetattr() fails.
            // The modes were read just now and nothing changed them through
            // their fields, so the structure nix read them into is all of them.
            TERMINAL_MODE_ON_STARTUP.get_or_init(|| libc::termios::from(modes.clone()));
            modes
        }
        Err(_) => zeroed_termios(),
    };

    if AT_EXIT
        .set(Box::new(move || {
            reader_deinit(will_restore_foreground_pgroup);
        }))
        .is_err()
    {
        unreachable!("the reader is initialised once, as the shell starts");
    }

    // Set the mode used for program execution, initialised to the current mode.
    let mut external_modes = terminal_mode_on_startup;
    term_fix_external_modes(&mut external_modes);

    // Disable flow control by default.
    external_modes.input_flags &= !FLOW_CONTROL_FLAGS;

    // Set the mode used for the terminal, initialised to the current mode.
    {
        let mut shell_modes = shell_modes();
        *shell_modes = external_modes.clone();
        term_fix_shell_modes(&mut shell_modes);
    }

    *TTY_MODES_FOR_EXTERNAL_CMDS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = external_modes;

    // Set up our fixed terminal modes once,
    // so we don't get flow control just because we inherited it.
    if is_interactive_session() && tcgetpgrp(std::io::stdin()) == Ok(getpgrp()) {
        term_donate(/*quiet=*/ true);
    }
}

/// Undoes what the reader did to the terminal as the shell exits: restores the terminal's modes
/// of the startup, disables the terminal's protocols, and with `restore_foreground_pgroup`,
/// hands the terminal back to the process group that held it at startup.
pub fn reader_deinit(restore_foreground_pgroup: bool) {
    restore_term_mode();
    deactivate_tty_protocols();
    if restore_foreground_pgroup {
        restore_term_foreground_process_group_for_exit();
    }
}

/// Restore the term mode if we own the terminal and are interactive (fish-shell issue 8705).
/// It's important we do this before `restore_foreground_process_group`,
/// otherwise we won't think we own the terminal.
pub fn restore_term_mode() {
    if !is_interactive_session() || tcgetpgrp(std::io::stdin()) != Ok(getpgrp()) {
        return;
    }
    if let Some(modes) = get_terminal_mode_on_startup() {
        // At the exit, a refusal leaves the terminal as the last program left it.
        _ = termios::tcsetattr(
            std::io::stdin(),
            termios::SetArg::TCSANOW,
            &Termios::from(*modes),
        );
    }
}

/// Change the history file for the current command reading context.
pub fn reader_change_history(history_id: HistoryId) {
    // We don't need to _change_ if we're not initialised yet.
    let Ok(mut data) = current_reader_data() else {
        return;
    };

    data.history.save();
    data.history = History::new(history_id);
    commandline_state_snapshot().history = Some(data.history.clone());
}

/// Sets the current reader's cursor selection mode, as `fish_cursor_selection_mode` changed to
/// `selection_mode`, and updates an active selection to it.
pub fn reader_change_cursor_selection_mode(selection_mode: CursorSelectionMode) {
    // We don't need to _change_ if we're not initialised yet.
    if let Ok(mut data) = current_reader_data() {
        if data.cursor_selection_mode == selection_mode {
            return;
        }
        let invalidates_selection = data.selection.is_some();
        data.cursor_selection_mode = selection_mode;
        if invalidates_selection {
            data.update_buff_pos(EditableLineTag::Commandline, None);
        }
    }
}

/// Sets the current reader's cursor end mode, as `fish_cursor_end_mode` changed to `end_mode`,
/// and updates an active selection to it.
pub fn reader_change_cursor_end_mode(end_mode: CursorEndMode) {
    // We don't need to _change_ if we're not initialised yet.
    if let Ok(mut data) = current_reader_data() {
        if data.cursor_end_mode == end_mode {
            return;
        }
        let invalidates_end = data.selection.is_some();
        data.cursor_end_mode = end_mode;
        if invalidates_end {
            data.update_buff_pos(EditableLineTag::Commandline, None);
        }
    }
}

/// The value of the boolean variable `name`: false where it is set to `0`, true where it is set
/// to anything else, and `default` where it is unset.
fn check_bool_var(vars: &dyn Environment, name: &wstr, default: bool) -> bool {
    vars.get(name)
        .map(|variable| variable.as_string())
        .map_or(default, |value| value != L!("0"))
}

/// Enable or disable autosuggestions based on the associated variable.
pub fn reader_set_autosuggestion_enabled(vars: &dyn Environment) {
    // We don't need to _change_ if we're not initialised yet.
    if let Ok(mut data) = current_reader_data() {
        let enable = check_bool_var(vars, L!("fish_autosuggestion_enabled"), true);
        if data.conf.autosuggest_ok != enable {
            data.conf.autosuggest_ok = enable;
            data.schedule_prompt_repaint();
        }
    }
}

/// Enable or disable transient prompt based on the associated variable.
pub fn reader_set_transient_prompt(vars: &dyn Environment) {
    // We don't need to _change_ if we're not initialised yet.
    if let Ok(mut data) = current_reader_data() {
        data.conf.transient_prompt = check_bool_var(vars, L!("fish_transient_prompt"), false);
    }
}

/// Tell the reader that it needs to re-exec the prompt and repaint.
/// This may be called in response to e.g. a colour variable change.
pub fn reader_schedule_prompt_repaint() {
    assert_is_main_thread();
    let Ok(mut data) = current_reader_data() else {
        return;
    };
    data.schedule_prompt_repaint();
}

/// Reads the terminal's size anew, and where its height changed, tells the current reader, which
/// redraws for the new height.
pub fn reader_update_termsize(parser: &mut Parser) {
    if !termsize_height_changed(parser) {
        return;
    }
    let Ok(data) = current_reader_data() else {
        return;
    };
    let mut reader = Reader::new(data, parser);
    reader.enqueue_event(CharEvent::Implicit(ImplicitEvent::NewWindowHeight));
}

/// Reads the terminal's size anew, and tells whether its height changed.
fn termsize_height_changed(parser: &mut Parser) -> bool {
    let last = termsize_last();
    termsize_update(parser).height() != last.height()
}

impl Reader<'_> {
    /// Reads the terminal's size anew, and where its height changed, redraws
    /// for the new height: `reader_update_termsize` for the reader that reads.
    pub(super) fn update_termsize(&mut self) {
        if self.with_parser(termsize_height_changed) {
            self.enqueue_event(CharEvent::Implicit(ImplicitEvent::NewWindowHeight));
        }
    }
}

/// Runs the readline command `char_event` on the current reader, for `commandline -f`: at once,
/// or queued behind a pending repaint. Nothing happens where the command line is read-only or no
/// reader reads.
///
/// # Panics
///
/// Panics if `char_event` is not a readline command.
pub(crate) fn reader_execute_readline_cmd(parser: &mut Parser, char_event: CharEvent) {
    if parser.scope().readonly_commandline {
        return;
    }
    let Ok(data) = current_reader_data() else {
        return;
    };
    let mut reader = Reader::new(data, parser);
    let CharEvent::Readline(readline_event) = &char_event else {
        unreachable!("the commandline builtin, the one caller, hands in readline commands alone");
    };
    if matches!(
        readline_event.cmd,
        ReadlineCmd::ClearScreenAndRepaint
            | ReadlineCmd::ForceRepaint
            | ReadlineCmd::RepaintMode
            | ReadlineCmd::Repaint
    ) {
        reader.queued_repaint = true;
    }
    if reader.queued_repaint {
        reader.input_data.queue_char(char_event);
        return;
    }
    if reader.rls.is_none() {
        reader.rls = Some(ReadlineLoopState::new());
    }
    reader.save_screen_state();
    _ = reader.handle_char_event(Some(char_event));
}

/// Jumps the current reader's cursor to the character `target` in `direction` with `precision`,
/// for `commandline --jump`, and remembers the jump for repeating it. Returns whether the
/// character was found; false where no reader reads.
#[must_use]
pub fn reader_jump(direction: JumpDirection, precision: JumpPrecision, target: char) -> bool {
    let Ok(mut data) = current_reader_data() else {
        return false;
    };
    data.save_screen_state();
    let tag = data.active_edit_line_tag();
    data.jump_and_remember_last_jump(direction, precision, tag, target, false)
}

/// Whether the current reader shows an autosuggestion, for `commandline --showing-suggestion`:
/// one that is more than a single space after the cursor's line.
#[must_use]
pub fn reader_showing_suggestion() -> bool {
    if !is_interactive_session() {
        return false;
    }
    if let Ok(data) = current_reader_data() {
        let suggestion = &data.autosuggestion.text;
        let is_single_space = suggestion.ends_with(L!(" "))
            && line_at_cursor(data.command_line.text(), data.command_line.position())
                == suggestion[..suggestion.len() - 1];
        !suggestion.is_empty() && !is_single_space
    } else {
        false
    }
}

/// Return the value of the interrupted flag, which is set by the `SIGINT` handler, and clear it
/// if it was set. If the current reader is interruptible, mark the reader as
/// `exit_loop_requested`.
pub fn reader_reading_interrupted(data: &mut ReaderData) -> i32 {
    let signal = reader_test_and_clear_interrupted();
    if signal == 0 {
        return 0;
    }
    if data.conf.exit_on_interrupt {
        data.exit_loop_requested = true;
        // We handled the interrupt ourselves, our caller doesn't need to handle it.
        return 0;
    }
    signal
}

/// Read one line of input. Before calling this function, `reader_push` must have been called in
/// order to set up a valid reader environment. If `nchars` is given, return after reading that
/// many characters even if a full line has not yet been read. Note: the returned value may be
/// longer than `nchars` if a single keypress resulted in multiple characters being inserted into
/// the command line.
///
/// # Panics
///
/// Panics if no reader was pushed.
pub fn reader_readline(
    parser: &mut Parser,
    old_modes: Option<Termios>,
    nchars: Option<NonZeroUsize>,
) -> Option<WString> {
    let Ok(data) = current_reader_data() else {
        unreachable!(
            "a reader is pushed before reader_readline and its push's hold has ended, as the \
             read builtin does"
        );
    };
    let mut reader = Reader::new(data, parser);
    reader.readline(old_modes, nchars)
}

/// Get the command line state. This may be fetched on a background thread. With `sync`, the
/// current reader's state is copied into the snapshot first, which only the main thread may do.
#[must_use]
pub fn commandline_get_state(sync: bool) -> CommandlineState {
    if sync && let Ok(data) = current_reader_data() {
        data.update_commandline_state();
    }
    commandline_state_snapshot().clone()
}

/// Set the command line text and position. This may be called on a background thread; the reader
/// will pick it up when it is done executing.
pub fn commandline_set_buffer(parser: &Parser, text: Option<WString>, cursor_pos: Option<usize>) {
    if parser.scope().readonly_commandline {
        return;
    }
    {
        let mut state = commandline_state_snapshot();
        if let Some(text) = text {
            state.text = text;
        }
        state.cursor_pos = cmp::min(cursor_pos.unwrap_or(usize::MAX), state.text.len());
    }
    if let Ok(mut data) = current_reader_data() {
        data.apply_commandline_state_changes();
    }
}

/// Sets the text of the pager's search field and the cursor in it, for `commandline` while the
/// search field is shown; the cursor goes to the end where `cursor_pos` is none or past it.
///
/// # Panics
///
/// Panics if the search field is not shown.
pub fn commandline_set_search_field(parser: &Parser, text: WString, cursor_pos: Option<usize>) {
    if parser.scope().readonly_commandline {
        return;
    }
    {
        let mut state = commandline_state_snapshot();
        assert!(state.search_field.is_some());
        let new_pos = cmp::min(cursor_pos.unwrap_or(usize::MAX), text.len());
        state.search_field = Some((text, new_pos));
    }
    if let Ok(mut data) = current_reader_data() {
        data.apply_commandline_state_changes();
    }
}

/// Return the current interactive reads loop count. Useful for determining how many commands have
/// been executed between invocations of code.
pub fn reader_run_count() -> u64 {
    RUN_COUNT.load(Ordering::Relaxed)
}

/// Returns the current "generation" of interactive status. Useful for determining whether the
/// previous command produced a status.
/// This is not incremented if the command being run produces no status,
/// (e.g. background job, or variable assignment).
pub fn reader_status_count() -> u64 {
    STATUS_COUNT.load(Ordering::Relaxed)
}

/// Name of the variable that tells how long it took, in milliseconds, for the previous
/// interactive command to complete.
const ENV_CMD_DURATION: &wstr = L!("CMD_DURATION");

/// Maximum length of prefix string when printing completion list. Longer prefixes will be
/// shortened with an ellipsis.
const PREFIX_MAX_LEN: usize = 9;

/// A simple prompt for reading shell commands that does not rely on fish specific commands, meaning
/// it will work even if fish is not installed. This is used by `read_i`.
const DEFAULT_PROMPT: &wstr = L!("echo -n \"$USER@$hostname $PWD \"'> '");

/// The name of the function that prints the fish prompt.
const LEFT_PROMPT_FUNCTION_NAME: &wstr = L!("fish_prompt");

/// The name of the function that prints the fish right prompt (RPROMPT).
const RIGHT_PROMPT_FUNCTION_NAME: &wstr = L!("fish_right_prompt");

/// The name of the function to use in place of the left prompt if we're in the debugger context.
const DEBUG_PROMPT_FUNCTION_NAME: &wstr = L!("fish_breakpoint_prompt");

/// The name of the function for getting the input mode indicator.
const MODE_PROMPT_FUNCTION_NAME: &wstr = L!("fish_mode_prompt");

/// The default title for the reader. This is used by `reader_readline`.
const DEFAULT_TITLE: &wstr = L!("echo (status current-command) \" \" $PWD");

/// The maximum number of characters to read from the keyboard without repainting. Note that this
/// readahead will only occur if new characters are available for reading, fish will never block for
/// more input without repainting.
const READAHEAD_MAX: usize = 256;

/// Helper to get the generation count
pub fn read_generation_count() -> u32 {
    GENERATION.load(Ordering::Relaxed)
}

/// We try to ensure that syntax highlighting completes appropriately before executing what the user
/// typed. But we do not want it to block forever - e.g. it may hang on determining if an arbitrary
/// argument is a path. This is how long we'll wait (in milliseconds) before giving up and
/// performing a no-io syntax highlighting. See fish-shell issue 7418 and fish-shell issue 5912.
const HIGHLIGHT_TIMEOUT_FOR_EXECUTION: Duration = Duration::from_millis(250);

/// The readers interrupt signal handler. Cancels all currently running blocks.
/// This is called from a signal handler!
pub fn signal_safe_reader_handle_sigint() {
    INTERRUPTED.store(SIGINT, Ordering::Relaxed);
}

/// Clear the interrupted flag unconditionally without handling anything. The flag could have been
/// set e.g. when an interrupt arrived just as we were ending an earlier `reader_readline`
/// invocation but before the `is_interactive_read` flag was cleared.
pub fn reader_reset_interrupted() {
    INTERRUPTED.store(0, Ordering::Relaxed);
}

/// Return the value of the interrupted flag, which is set by the `SIGINT` handler, and clear it
/// if it was set. In practice this will return 0 or `SIGINT`.
pub fn reader_test_and_clear_interrupted() -> i32 {
    let signal = INTERRUPTED.load(Ordering::Relaxed);
    if signal != 0 {
        INTERRUPTED.store(0, Ordering::Relaxed);
    }
    signal
}

/// Mark that we received an exit signal (`SIGHUP` or `SIGTERM`). Invoked from a signal handler.
pub fn signal_safe_reader_set_exit_signal(signal: i32) {
    // Beware, we may be in a signal handler.
    EXIT_SIGNAL.store(signal, Ordering::Relaxed);
}

/// Return the exit signal we received, or 0 if none.
pub fn reader_exit_signal() -> i32 {
    EXIT_SIGNAL.load(Ordering::Relaxed)
}

/// Whether we received `SIGHUP` or `SIGTERM` and should exit.
fn reader_received_exit_signal() -> bool {
    reader_exit_signal() != 0
}

#[cfg(test)]
mod tests {
    //! The harness the reader's tests share: a reader on a test parser
    //! whose command line is written as text with `^` at the cursor.

    use std::time::Instant;

    use super::iothreads::Debouncers;
    use super::{EditableLineTag, Reader, ReadlineLoopState, fake_scoped_reader};
    use crate::common::PROGRAM_NAME;
    use crate::input::ReadlineCmd;
    use crate::kill::kill_entries;
    use crate::prelude::*;
    use crate::tests::prelude::{TestParser, serial, test_init};
    use crate::threads::Debounce;
    use crate::timeout::Timeout;
    use crate::tty_handoff::XTVERSION;

    /// The command line `text` with `^` where the cursor stands, read as the
    /// line and the cursor's place.
    pub(super) fn line_and_cursor(text: &str) -> (WString, usize) {
        let cursor = text
            .find('^')
            .map_or(text.chars().count(), |byte| text[..byte].chars().count());
        (WString::from_str(&text.replace('^', "")), cursor)
    }

    /// Runs `body` on a reader of a test parser whose command line is
    /// `before` (the cursor at `^`), holding the tests' serial lock all the
    /// while, so that what `body` reads of shared state (the killring, the
    /// history) is its own.
    pub(super) fn with_reader<R>(before: &str, body: impl FnOnce(&mut Reader<'_>) -> R) -> R {
        let _serial = serial();
        test_init();
        let parser = &mut TestParser::new();
        let mut reader = fake_scoped_reader(parser);
        reader.rls = Some(ReadlineLoopState::new());
        let (text, cursor) = line_and_cursor(before);
        reader.set_command_line_and_position(EditableLineTag::Commandline, text, cursor);
        body(&mut reader)
    }

    /// The reader's command line with `^` where its cursor stands.
    pub(super) fn with_cursor_marked(reader: &Reader<'_>) -> String {
        let line = reader.command_line.text().to_string();
        let position = reader.command_line.position();
        let (head, tail) = line.split_at(
            line.char_indices()
                .nth(position)
                .map_or(line.len(), |(byte, _)| byte),
        );
        format!("{head}^{tail}")
    }

    /// Runs `commands` on a reader whose command line is `before` (the
    /// cursor at `^`), and gives the command line after them with `^` where
    /// the cursor ended.
    pub(super) fn edited(before: &str, commands: &[ReadlineCmd]) -> String {
        with_reader(before, |reader| {
            for &command in commands {
                reader.handle_readline_command(command);
            }
            with_cursor_marked(reader)
        })
    }

    /// Runs `commands` on the reader as the read loop hands them on: the
    /// length of the last yank is forgotten unless a yank came just before,
    /// and each command is remembered as the last one, so that kills join and
    /// `yank-pop` follows a yank as they do when typed.
    ///
    /// The program's name is set as the shell's `main` sets it, and the
    /// terminal's version stays empty, as the reader leaves it where the
    /// terminal does not answer the query, so that the commands that run the
    /// prompt and repaint can; and a flash counts as just shown, so that the
    /// next one returns at once rather than wait for it.
    pub(super) fn run(reader: &mut Reader<'_>, commands: &[ReadlineCmd]) {
        PROGRAM_NAME.get_or_init(|| L!("aosh"));
        XTVERSION.get_or_init(WString::new);
        reader.last_flash = Some(Instant::now());
        for &command in commands {
            if !matches!(
                reader.rls().last_cmd,
                Some(ReadlineCmd::Yank | ReadlineCmd::YankPop)
            ) {
                reader.rls_mut().yank_len = 0;
            }
            reader.handle_readline_command(command);
            reader.rls_mut().last_cmd = Some(command);
        }
    }

    /// The command line `before` after `commands`, run as the read loop runs
    /// them, with `^` where the cursor ended.
    pub(super) fn after(before: &str, commands: &[ReadlineCmd]) -> String {
        with_reader(before, |reader| {
            run(reader, commands);
            with_cursor_marked(reader)
        })
    }

    /// Asserts every case of the table: the command line before, the
    /// commands, and the command line after them.
    pub(super) fn assert_edits(cases: &[(&str, &[ReadlineCmd], &str)]) {
        for &(before, commands, expected) in cases {
            assert_eq!(
                after(before, commands),
                expected,
                "{before:?} after {commands:?}"
            );
        }
    }

    /// Asserts every case of the table: the command line before, the kill
    /// commands, the command line after them and the killring's newest entry.
    pub(super) fn assert_kills(cases: &[(&str, &[ReadlineCmd], &str, &str)]) {
        for &(before, commands, expected, killed) in cases {
            let outcome = with_reader(before, |reader| {
                run(reader, commands);
                (
                    with_cursor_marked(reader),
                    kill_entries().first().map(ToString::to_string),
                )
            });
            assert_eq!(
                outcome,
                (expected.to_owned(), Some(killed.to_owned())),
                "{before:?} after {commands:?}"
            );
        }
    }

    /// Types `text` character by character as the read loop inserts typed
    /// keys: each one inserted at the cursor, and no command remembered.
    pub(super) fn type_text(reader: &mut Reader<'_>, text: &str) {
        for character in text.chars() {
            reader.insert_char(EditableLineTag::Commandline, character);
            reader.rls_mut().last_cmd = None;
        }
    }

    /// The result computed by the background thread of the debouncer that
    /// `debouncer` picks out of `debouncers`, once the thread signals it,
    /// waiting `Timeout::Answer` at most.
    ///
    /// A signal left from an earlier request is dropped first; the result is
    /// stored before its signal, so it is either there now or its signal is
    /// still to come.
    pub(super) fn background_result<R: Send + 'static>(
        debouncers: &mut Debouncers,
        debouncer: impl FnOnce(&mut Debouncers) -> &mut Debounce<R>,
    ) -> R {
        debouncers.event_signaller.try_consume();
        let debouncer = debouncer(debouncers);
        debouncer
            .take_result()
            .or_else(|| debouncer.take_result_with_timeout(Timeout::Answer.duration()))
            .expect("a background thread of the reader answers within the wait")
    }

    /// A new pseudo-terminal, its controlling side first and its terminal
    /// side second: a terminal of the test's own, whose modes the tests set
    /// and read back without touching the test process's own terminal.
    pub(super) fn pseudo_terminal() -> (std::os::fd::OwnedFd, std::os::fd::OwnedFd) {
        let pair = nix::pty::openpty(None, None).expect("a pseudo-terminal opens");
        (pair.master, pair.slave)
    }

    /// Readies the screen for painting as the terminal's start-up does
    /// where the terminal tells no version: an empty `XTVERSION`.
    pub(super) fn ready_to_paint() {
        crate::tty_handoff::XTVERSION.get_or_init(WString::new);
    }

    /// Hides the prompt functions' side effects on the terminal the tests
    /// run in: defines `fish_title` printing nothing (so that no title is
    /// written) and sets `MC_SID` (so that no terminal query is sent); and
    /// readies the screen for painting.
    pub(super) fn quiet_terminal(parser: &mut crate::parser::Parser) {
        use crate::env::EnvMode;
        use crate::io::IoChain;
        use crate::parser::ParserEnvSetMode;
        ready_to_paint();
        parser.eval(L!("function fish_title; end"), &IoChain::new());
        parser.set_one(
            L!("MC_SID"),
            ParserEnvSetMode::new(EnvMode::LOCAL),
            L!("1").to_owned(),
        );
    }

    /// Removes the functions `names` that a test defined.
    pub(super) fn erase_functions(parser: &mut crate::parser::Parser, names: &str) {
        parser.eval(
            &WString::from_str(&format!("functions -e {names}")),
            &crate::io::IoChain::new(),
        );
    }

    mod exit_and_interrupt_flags {
        use libc::SIGINT;

        use super::with_reader;
        use crate::reader::{
            ExitState, reader_exit_signal, reader_reading_interrupted, reader_reset_interrupted,
            reader_test_and_clear_interrupted, signal_safe_reader_handle_sigint,
        };
        use crate::tests::prelude::serial;

        /// Verifies: REQ-SHELL-454. Technique: exhaustive. Oracle: specification.
        ///
        /// Every byte the exit state can hold reads back as one state: the
        /// three discriminants as their states, any other value as no exit.
        #[test]
        fn exit_state_reads_each_stored_byte_as_one_state() {
            for value in 0..=u8::MAX {
                let state = ExitState::of(value);
                let expected_matches = match value {
                    1 => matches!(state, ExitState::RunningHandlers),
                    2 => matches!(state, ExitState::FinishedHandlers),
                    _ => matches!(state, ExitState::None),
                };
                assert!(expected_matches, "byte {value}");
            }
        }

        /// Verifies: REQ-SHELL-287. Technique: state-transition. Oracle: invariant.
        ///
        /// An interrupt is reported once and then cleared, a reset clears it
        /// unreported, and no exit signal is pending while tests run.
        #[test]
        fn interrupt_flag_is_reported_once_and_then_cleared() {
            let _serial = serial();
            reader_reset_interrupted();
            assert_eq!(reader_test_and_clear_interrupted(), 0);
            signal_safe_reader_handle_sigint();
            assert_eq!(reader_test_and_clear_interrupted(), SIGINT);
            assert_eq!(reader_test_and_clear_interrupted(), 0);
            signal_safe_reader_handle_sigint();
            reader_reset_interrupted();
            assert_eq!(reader_test_and_clear_interrupted(), 0);
            assert_eq!(reader_exit_signal(), 0);
        }

        /// Verifies: REQ-SHELL-287. Technique: decision-table. Oracle: invariant.
        ///
        /// An interrupt ends a read that exits on interrupt (and is handled
        /// there), and is handed to the caller of any other read.
        #[test]
        fn interrupt_ends_only_a_read_that_exits_on_interrupt() {
            with_reader("^", |reader| {
                for (exit_on_interrupt, interrupted, reported, exit_requested) in [
                    (false, false, 0, false),
                    (false, true, SIGINT, false),
                    (true, false, 0, false),
                    (true, true, 0, true),
                ] {
                    reader.conf.exit_on_interrupt = exit_on_interrupt;
                    reader.exit_loop_requested = false;
                    reader_reset_interrupted();
                    if interrupted {
                        signal_safe_reader_handle_sigint();
                    }
                    assert_eq!(reader_reading_interrupted(reader), reported);
                    assert_eq!(reader.exit_loop_requested, exit_requested);
                }
                reader.conf.exit_on_interrupt = false;
            });
        }
    }

    mod reader_stack {
        use super::super::EditableLineTag;
        use crate::history::{HistoryId, MemoryHistoryId};
        use crate::prelude::*;
        use crate::reader::{
            ReaderConfig, Refusal, commandline_get_state, commandline_set_buffer,
            current_reader_data, fake_scoped_reader, reader_in_interactive_read, reader_pop,
            reader_push,
        };
        use crate::tests::prelude::{TestParser, serial, test_init};

        /// Verifies: REQ-SHELL-469. Technique: state-transition. Oracle: invariant.
        ///
        /// A pushed reader is held by its guard until the guard pops it: a
        /// second hold is refused meanwhile, and granted while the guard lends
        /// it; it counts as an interactive read when it exits on interrupt and
        /// is lent to the code that asks.
        #[test]
        fn scoped_reader_is_held_until_its_guard_drops() {
            let _serial = serial();
            test_init();
            let parser = &mut TestParser::new();
            assert_eq!(current_reader_data().err(), Some(Refusal::Empty));
            assert!(!reader_in_interactive_read());
            {
                let mut reader = fake_scoped_reader(parser);
                // The reader writes itself out by its state alone.
                assert!(format!("{:?}", *reader).starts_with("Reader { data: ReaderData { conf: "));
                assert_eq!(current_reader_data().err(), Some(Refusal::InUse));
                assert!(reader.lend(|| current_reader_data().is_ok()));
                assert!(!reader.lend(reader_in_interactive_read));
                reader.conf.exit_on_interrupt = true;
                assert!(reader.lend(reader_in_interactive_read));
                // Held, the reader is asked nothing.
                assert!(!reader_in_interactive_read());
            }
            assert_eq!(current_reader_data().err(), Some(Refusal::Empty));
            assert!(!reader_in_interactive_read());
        }

        /// Verifies: REQ-SHELL-469. Technique: state-transition. Oracle: invariant.
        ///
        /// `reader_push` stacks readers newest on top, the first taking the
        /// command line the snapshot holds; `reader_pop` returns to the one
        /// below, and popping the last empties the snapshot.
        #[test]
        fn pushed_readers_are_popped_newest_first() {
            let _serial = serial();
            test_init();
            let parser = &mut TestParser::new();
            parser.interactive_initialised = true;
            let private = || HistoryId::Memory(MemoryHistoryId::PrivateMode);
            let config = |marker: &str| ReaderConfig {
                inputfd: -1,
                left_prompt_cmd: WString::from_str(marker),
                ..Default::default()
            };
            commandline_set_buffer(parser, Some(L!("from script").to_owned()), Some(4));
            {
                let first = reader_push(parser, private(), config("first"));
                assert_eq!(first.command_line.text(), L!("from script"));
                assert_eq!(first.command_line.position(), 4);
            }
            let second = reader_push(parser, private(), config("second"));
            assert!(second.command_line.text().is_empty());
            // Its hold ends as the parser it was pushed with is given back, as `read_i` does
            // before its pop.
            assert!(second.into_parser().interactive_initialised);
            assert!(current_reader_data().is_ok());
            let marker = || {
                current_reader_data()
                    .ok()
                    .map(|data| data.conf.left_prompt_cmd.clone())
            };
            assert_eq!(marker(), Some(L!("second").to_owned()));
            reader_pop();
            assert_eq!(marker(), Some(L!("first").to_owned()));
            reader_pop();
            assert_eq!(marker(), None);
            let state = commandline_get_state(false);
            assert!(state.text.is_empty());
            assert!(state.history.is_none());
        }

        /// Verifies: REQ-SHELL-469. Technique: state-transition. Oracle: invariant.
        ///
        /// The reader that reads holds itself: `commandline`'s change made
        /// while it is held reaches only the snapshot, never the reader (the
        /// nested access is refused), and the same change made while it is
        /// lent -- as a binding's script runs -- reaches the reader.
        #[test]
        fn a_change_reaches_the_reader_only_while_it_is_lent() {
            let _serial = serial();
            test_init();
            let parser = &mut TestParser::new();
            let mut reader = fake_scoped_reader(parser);
            commandline_set_buffer(reader.parser(), Some(L!("refused").to_owned()), None);
            assert!(reader.command_line.text().is_empty());
            assert_eq!(commandline_get_state(false).text, L!("refused"));
            reader.with_parser(|parser| {
                commandline_set_buffer(parser, Some(L!("taken").to_owned()), Some(2));
            });
            assert_eq!(reader.command_line.text(), L!("taken"));
            assert_eq!(reader.command_line.position(), 2);
        }

        /// Verifies: REQ-SHELL-469. Technique: state-transition. Oracle: invariant.
        ///
        /// `reader_pop` while the reader below is held, not lent, pops the
        /// reader above alone and leaves the held one as its holder has it.
        #[test]
        fn a_pop_over_a_held_reader_leaves_it_to_its_holder() {
            let _serial = serial();
            test_init();
            let parser = &mut TestParser::new();
            parser.interactive_initialised = true;
            let mut reader = fake_scoped_reader(parser);
            reader.with_parser(|parser| {
                drop(reader_push(
                    parser,
                    HistoryId::Memory(MemoryHistoryId::PrivateMode),
                    ReaderConfig {
                        inputfd: -1,
                        ..Default::default()
                    },
                ));
            });
            reader.set_command_line_and_position(
                EditableLineTag::Commandline,
                L!("kept").to_owned(),
                4,
            );
            reader_pop();
            assert_eq!(current_reader_data().err(), Some(Refusal::InUse));
            assert_eq!(reader.command_line.text(), L!("kept"));
        }
    }

    mod window_height {
        use std::os::fd::OwnedFd;

        use nix::pty::{Winsize, openpty};
        use nix::unistd::{dup, dup2_stdin};

        use super::with_reader;
        use crate::input::{CharEvent, ImplicitEvent};
        use crate::io::IoChain;
        use crate::parser::Parser;
        use crate::prelude::*;
        use crate::reader::{Reader, reader_update_termsize};
        use crate::termsize::{
            handle_columns_lines_var_change, signal_safe_termsize_invalidate_tty, termsize_last,
        };

        /// The test process's standard input, kept while a terminal stands in
        /// its place, and put back as this drops, also where the test fails.
        struct KeptInput(OwnedFd);

        impl Drop for KeptInput {
            fn drop(&mut self) {
                _ = dup2_stdin(&self.0);
            }
        }

        /// Runs `commands`, which set `LINES` to 17, and takes the size from
        /// the variables as their handler does once the Shell has started
        /// (a test starts no Shell, so no handler runs on its own).
        fn set_lines(parser: &mut Parser, commands: &str) {
            parser.eval(&WString::from_str(commands), &IoChain::new());
            handle_columns_lines_var_change(parser.vars());
            assert_eq!(termsize_last().height(), 17, "LINES gives the height");
        }

        /// How many redraws for a new window height wait in the reader's queue.
        fn new_heights(reader: &Reader<'_>) -> usize {
            reader
                .input_data
                .queue
                .iter()
                .filter(|event| {
                    matches!(event, CharEvent::Implicit(ImplicitEvent::NewWindowHeight))
                })
                .count()
        }

        /// Verifies: REQ-SHELL-469. Technique: state-transition. Oracle: specification
        /// (fish 4.10.0's `doc_src/language.rst`, `COLUMNS` and `LINES`).
        ///
        /// The height `LINES` sets holds until the terminal says its size
        /// changed; then the size is read from the terminal (standard input,
        /// here a terminal 41 rows high), and a height other than the one
        /// before queues one redraw, by the reader's own reading and by
        /// `reader_update_termsize` run with the reader lent, as the signal's
        /// handler runs it; a reading that finds the same height queues none.
        #[test]
        fn a_changed_height_queues_one_redraw_and_an_unchanged_none() {
            with_reader("^", |reader| {
                let window = Winsize {
                    ws_row: 41,
                    ws_col: 80,
                    ws_xpixel: 0,
                    ws_ypixel: 0,
                };
                let terminal = openpty(Some(&window), None).expect("a pseudo-terminal opens");
                let kept = KeptInput(dup(std::io::stdin()).expect("standard input is kept"));
                dup2_stdin(&terminal.slave).expect("the terminal becomes standard input");
                reader
                    .with_parser(|parser| set_lines(parser, "set -g COLUMNS 80; set -g LINES 17"));
                reader.update_termsize();
                assert_eq!(
                    new_heights(reader),
                    0,
                    "LINES holds until the terminal changes"
                );
                signal_safe_termsize_invalidate_tty();
                reader.update_termsize();
                assert_eq!(new_heights(reader), 1);
                signal_safe_termsize_invalidate_tty();
                reader.update_termsize();
                assert_eq!(
                    new_heights(reader),
                    1,
                    "the same height again queues nothing"
                );
                reader.with_parser(|parser| {
                    set_lines(parser, "set -g LINES 17");
                    signal_safe_termsize_invalidate_tty();
                    reader_update_termsize(parser);
                });
                assert_eq!(new_heights(reader), 2);
                drop(kept);
                signal_safe_termsize_invalidate_tty();
                reader.with_parser(|parser| {
                    parser.eval(L!("set -e -g COLUMNS; set -e -g LINES"), &IoChain::new());
                    handle_columns_lines_var_change(parser.vars());
                });
                reader.input_data.queue.clear();
            });
        }
    }

    mod commandline_state {
        use super::{with_cursor_marked, with_reader};
        use crate::prelude::*;
        use crate::reader::{
            commandline_get_state, commandline_set_buffer, commandline_set_search_field,
            fake_scoped_reader,
        };
        use crate::tests::prelude::{TestParser, serial, test_init};

        /// Verifies: REQ-SHELL-394. Technique: boundary, partition. Oracle: invariant.
        ///
        /// `commandline` replaces the line and moves the cursor, the cursor
        /// staying within the line; a read-only command line stays as it is.
        #[test]
        fn commandline_buffer_keeps_the_cursor_within_the_line() {
            with_reader("ab^c", |reader| {
                reader.with_parser(|parser| {
                    commandline_set_buffer(parser, Some(L!("hello").to_owned()), Some(99));
                });
                assert_eq!(with_cursor_marked(reader), "hello^");
                reader.with_parser(|parser| {
                    commandline_set_buffer(parser, None, Some(1));
                });
                assert_eq!(with_cursor_marked(reader), "h^ello");
                let state = reader.lend(|| commandline_get_state(true));
                assert_eq!(state.text, L!("hello"));
                assert_eq!(state.cursor_pos, 1);
                assert!(state.history.is_some());
                {
                    let _readonly = reader.parser().push_scope(|scope| {
                        scope.readonly_commandline = true;
                    });
                    reader.with_parser(|parser| {
                        commandline_set_buffer(parser, Some(L!("other").to_owned()), None);
                    });
                    reader.with_parser(|parser| {
                        commandline_set_search_field(parser, L!("x").to_owned(), None);
                    });
                }
                assert_eq!(with_cursor_marked(reader), "h^ello");
            });
        }

        /// Verifies: REQ-SHELL-394. Technique: boundary. Oracle: invariant.
        ///
        /// While the pager's search field is shown, `commandline` sets its
        /// text and cursor, the cursor staying within the field.
        #[test]
        fn commandline_search_field_keeps_the_cursor_within_the_field() {
            with_reader("abc^", |reader| {
                reader.pager.set_search_field_shown(true);
                let state = reader.lend(|| commandline_get_state(true));
                assert_eq!(state.search_field, Some((WString::new(), 0)));
                reader.with_parser(|parser| {
                    commandline_set_search_field(parser, L!("needle").to_owned(), Some(99));
                });
                assert_eq!(reader.pager.search_field_line.text(), L!("needle"));
                assert_eq!(reader.pager.search_field_line.position(), 6);
                reader.with_parser(|parser| {
                    commandline_set_search_field(parser, L!("needle").to_owned(), Some(6));
                });
                assert_eq!(reader.pager.search_field_line.position(), 6);
                assert_eq!(with_cursor_marked(reader), "abc^");
                reader.pager.set_search_field_shown(false);
                reader.update_commandline_state();
                reader.with_parser(|parser| {
                    commandline_set_buffer(parser, None, None);
                });
            });
        }

        /// Verifies: REQ-SHELL-394. Technique: partition. Oracle: invariant.
        ///
        /// With no reader reading, `commandline` still records the search
        /// field's text and cursor in the snapshot.
        #[test]
        fn search_field_without_a_reader_is_kept_in_the_snapshot() {
            let _serial = serial();
            test_init();
            let parser = &mut TestParser::new();
            {
                let mut reader = fake_scoped_reader(parser);
                reader.pager.set_search_field_shown(true);
                reader.update_commandline_state();
            }
            commandline_set_search_field(parser, L!("kept").to_owned(), None);
            let kept = commandline_get_state(false).search_field;
            {
                let reader = fake_scoped_reader(parser);
                reader.update_commandline_state();
            }
            assert_eq!(kept, Some((L!("kept").to_owned(), 4)));
            assert_eq!(commandline_get_state(false).search_field, None);
        }
    }

    mod reader_settings {
        use super::{with_cursor_marked, with_reader};
        use crate::history::{History, HistoryId, MemoryHistoryId};
        use crate::prelude::*;
        use crate::reader::{
            CursorEndMode, CursorSelectionMode, JumpDirection, JumpPrecision, SelectionData,
            check_bool_var, reader_change_cursor_end_mode, reader_change_cursor_selection_mode,
            reader_change_history, reader_jump, reader_save_screen_state,
            reader_schedule_prompt_repaint, reader_set_autosuggestion_enabled,
            reader_set_transient_prompt,
        };
        use crate::tests::prelude::{TestEnvironment, serial, test_init};

        /// An environment holding the variables `pairs`, names with values.
        fn environment(pairs: &[(&str, &str)]) -> TestEnvironment {
            let mut environment = TestEnvironment::new();
            for (name, value) in pairs {
                environment
                    .vars
                    .insert(WString::from_str(name), WString::from_str(value));
            }
            environment
        }

        /// Verifies: REQ-SHELL-278. Technique: partition. Oracle: invariant.
        ///
        /// A boolean variable is false only when set to `0`, true for any
        /// other value, and takes the default when unset.
        #[test]
        fn boolean_variable_is_false_only_when_set_to_zero() {
            let name = L!("aosh_flag");
            for (value, default, expected) in [
                (None, true, true),
                (None, false, false),
                (Some("0"), true, false),
                (Some("1"), false, true),
                (Some("no"), false, true),
            ] {
                let environment = match value {
                    Some(value) => environment(&[("aosh_flag", value)]),
                    None => environment(&[]),
                };
                assert_eq!(check_bool_var(&environment, name, default), expected);
            }
        }

        /// Verifies: REQ-SHELL-278. Technique: state-transition. Oracle: invariant.
        ///
        /// Turning autosuggestions off repaints the prompt once, and the
        /// transient prompt follows its variable.
        #[test]
        fn autosuggestion_and_transient_prompt_settings_follow_their_variables() {
            with_reader("^", |reader| {
                reader.conf.autosuggest_ok = true;
                reader.force_exec_prompt_and_repaint = false;
                let off = environment(&[
                    ("fish_autosuggestion_enabled", "0"),
                    ("fish_transient_prompt", "1"),
                ]);
                reader.lend(|| reader_set_autosuggestion_enabled(&off));
                assert!(!reader.conf.autosuggest_ok);
                assert!(reader.force_exec_prompt_and_repaint);
                reader.force_exec_prompt_and_repaint = false;
                reader.lend(|| reader_set_autosuggestion_enabled(&off));
                assert!(!reader.force_exec_prompt_and_repaint);
                reader.lend(|| reader_set_transient_prompt(&off));
                assert!(reader.conf.transient_prompt);
                reader.lend(|| reader_set_transient_prompt(&environment(&[])));
                assert!(!reader.conf.transient_prompt);
                reader.lend(reader_schedule_prompt_repaint);
                assert!(reader.force_exec_prompt_and_repaint);
            });
        }

        /// Verifies: REQ-SHELL-394. Technique: partition. Oracle: invariant.
        ///
        /// With no reader reading, the settings and the jump change nothing
        /// and report no jump.
        #[test]
        fn settings_without_a_reader_change_nothing() {
            let _serial = serial();
            test_init();
            let environment = environment(&[("fish_autosuggestion_enabled", "0")]);
            reader_set_autosuggestion_enabled(&environment);
            reader_set_transient_prompt(&environment);
            reader_schedule_prompt_repaint();
            reader_save_screen_state();
            reader_change_history(HistoryId::Memory(MemoryHistoryId::BuiltinRead));
            reader_change_cursor_selection_mode(CursorSelectionMode::Inclusive);
            reader_change_cursor_end_mode(CursorEndMode::Inclusive);
            assert!(!reader_jump(JumpDirection::Forward, JumpPrecision::To, 'x'));
        }

        /// Verifies: REQ-SHELL-273. Technique: decision-table. Oracle: invariant.
        ///
        /// An inclusive selection mode takes the character under the cursor
        /// into the selection, and an inclusive end mode keeps the cursor on
        /// the last character.
        #[test]
        fn cursor_modes_reshape_an_active_selection() {
            with_reader("a^bc", |reader| {
                reader.selection = Some(SelectionData {
                    begin: 1,
                    start: 1,
                    stop: 1,
                });
                reader.lend(|| reader_change_cursor_selection_mode(CursorSelectionMode::Exclusive));
                assert_eq!(reader.get_selection(), None);
                reader.lend(|| reader_change_cursor_selection_mode(CursorSelectionMode::Inclusive));
                assert_eq!(reader.get_selection(), Some(1..2));
                reader.lend(|| reader_change_cursor_selection_mode(CursorSelectionMode::Exclusive));
                assert_eq!(reader.get_selection(), None);
                reader.command_line.set_position(3);
                reader.lend(|| reader_change_cursor_end_mode(CursorEndMode::Inclusive));
                assert_eq!(with_cursor_marked(reader), "ab^c");
                reader.lend(|| reader_change_cursor_end_mode(CursorEndMode::Inclusive));
                assert_eq!(with_cursor_marked(reader), "ab^c");
                reader.selection = None;
                reader.lend(|| reader_change_cursor_end_mode(CursorEndMode::Exclusive));
                reader.lend(|| reader_change_cursor_selection_mode(CursorSelectionMode::Inclusive));
                assert_eq!(reader.cursor_selection_mode, CursorSelectionMode::Inclusive);
                assert_eq!(reader.cursor_end_mode, CursorEndMode::Exclusive);
            });
        }

        /// Verifies: REQ-SHELL-276. Technique: state-transition. Oracle: relation.
        ///
        /// Changing the history makes the reader and the snapshot use the
        /// history of the new name.
        #[test]
        fn changed_history_is_the_one_of_the_new_name() {
            with_reader("^", |reader| {
                let read_history = HistoryId::Memory(MemoryHistoryId::BuiltinRead);
                reader.lend(|| reader_change_history(read_history.clone()));
                assert!(std::sync::Arc::ptr_eq(
                    &reader.history,
                    &History::new(read_history)
                ));
                let snapshot = crate::reader::commandline_get_state(false).history;
                assert!(
                    snapshot
                        .is_some_and(|history| std::sync::Arc::ptr_eq(&history, &reader.history))
                );
            });
        }

        /// Verifies: REQ-SHELL-274. Technique: partition, boundary. Oracle: specification.
        ///
        /// `commandline --jump` moves to the character's next occurrence in
        /// the direction, or just before it, and leaves the cursor where it
        /// is when there is none.
        #[test]
        fn commandline_jump_moves_to_the_next_occurrence() {
            use JumpDirection::{Backward, Forward};
            use JumpPrecision::{Till, To};
            let jumped = |before: &str, direction, precision, target| {
                with_reader(before, |reader| {
                    let found = reader.lend(|| reader_jump(direction, precision, target));
                    (found, with_cursor_marked(reader))
                })
            };
            assert_eq!(jumped("^a-b-c", Forward, To, 'b'), (true, "a-^b-c".into()));
            assert_eq!(
                jumped("^a-b-c", Forward, Till, 'b'),
                (true, "a^-b-c".into())
            );
            assert_eq!(jumped("a-b-c^", Backward, To, 'a'), (true, "^a-b-c".into()));
            assert_eq!(
                jumped("a-b-c^", Backward, Till, 'a'),
                (true, "a^-b-c".into())
            );
            assert_eq!(jumped("^a-b-c", Forward, To, 'z'), (false, "^a-b-c".into()));
        }
    }

    mod reader_entry_points {
        use std::os::fd::AsRawFd;

        use super::{ready_to_paint, with_cursor_marked, with_reader};
        use crate::env::EnvMode;
        use crate::input::{CharEvent, ReadlineCmd};
        use crate::parser::ParserEnvSetMode;
        use crate::prelude::*;
        use crate::reader::{
            EditableLineTag, errno_of, interactive_reader_config, querying_allowed,
            read_generation_count, read_initial_query_answers, reader_deinit,
            reader_execute_readline_cmd, reader_showing_suggestion, reader_update_termsize,
            restore_term_mode,
        };
        use crate::tests::prelude::{TestEnvironment, TestParser, serial, test_init};

        /// Verifies: REQ-SHELL-394. Technique: state-transition. Oracle: specification.
        ///
        /// `commandline -f` runs an editing command at once, but queues it
        /// behind a pending repaint; a read-only command line ignores it.
        #[test]
        fn commandline_function_runs_at_once_or_behind_a_repaint() {
            let readline = |command| CharEvent::from_readline(command, vec![]);
            ready_to_paint();
            with_reader("ab^c", |reader| {
                reader.rls = None;
                reader.with_parser(|parser| {
                    reader_execute_readline_cmd(parser, readline(ReadlineCmd::BeginningOfLine));
                });
                assert_eq!(with_cursor_marked(reader), "^abc");
                reader.with_parser(|parser| {
                    reader_execute_readline_cmd(parser, readline(ReadlineCmd::ForwardChar));
                });
                reader.with_parser(|parser| {
                    reader_execute_readline_cmd(parser, readline(ReadlineCmd::BackwardChar));
                });
                assert_eq!(with_cursor_marked(reader), "^abc");
                {
                    let _readonly = reader.parser().push_scope(|scope| {
                        scope.readonly_commandline = true;
                    });
                    reader.with_parser(|parser| {
                        reader_execute_readline_cmd(parser, readline(ReadlineCmd::EndOfLine));
                    });
                }
                assert_eq!(with_cursor_marked(reader), "^abc");
                reader.with_parser(|parser| {
                    reader_execute_readline_cmd(parser, readline(ReadlineCmd::Repaint));
                });
                assert!(reader.queued_repaint);
                reader.with_parser(|parser| {
                    reader_execute_readline_cmd(parser, readline(ReadlineCmd::EndOfLine));
                });
                assert_eq!(with_cursor_marked(reader), "^abc");
                let queued: Vec<_> = reader
                    .input_data
                    .queue
                    .iter()
                    .filter(|event| matches!(event, CharEvent::Readline(_)))
                    .filter_map(CharEvent::get_readline)
                    .collect();
                assert!(queued.ends_with(&[ReadlineCmd::Repaint, ReadlineCmd::EndOfLine]));
            });
        }

        /// Verifies: REQ-SHELL-394. Technique: partition. Oracle: invariant.
        ///
        /// With no reader reading, `commandline -f` and a change of the
        /// terminal's size do nothing, and no suggestion is reported.
        #[test]
        fn entry_points_without_a_reader_do_nothing() {
            let _serial = serial();
            test_init();
            let parser = &mut TestParser::new();
            reader_execute_readline_cmd(
                parser,
                CharEvent::from_readline(ReadlineCmd::EndOfLine, vec![]),
            );
            reader_update_termsize(parser);
            assert!(!reader_showing_suggestion());
            restore_term_mode();
            reader_deinit(false);
        }

        /// Verifies: REQ-SHELL-393. Technique: partition. Oracle: invariant.
        ///
        /// At start-up the terminal's answers are read until the answer to
        /// the last query, the first background colour kept and the cursor
        /// position passed over; an interrupt ends the wait with no colour.
        #[test]
        fn initial_answers_are_read_until_the_last_query_is_answered() {
            use crate::input::{
                ImplicitEvent, InputEventQueuer as _, QueryResponse, QueryResultEvent,
            };
            let colour = crate::input::BackgroundColour::new;
            let answer = |response| CharEvent::QueryResult(QueryResultEvent::Response(response));
            let (read_end, _write_end) = nix::unistd::pipe().unwrap();
            let mut queue = crate::input::InputEventQueue::new(read_end.as_raw_fd(), None);
            queue.push_back(answer(QueryResponse::CursorPosition(
                crate::key::ViewportPosition { x: 1, y: 2 },
            )));
            queue.push_back(CharEvent::Implicit(ImplicitEvent::CheckExit));
            queue.push_back(answer(QueryResponse::BackgroundColour(colour(0, 0, 0))));
            queue.push_back(answer(QueryResponse::BackgroundColour(colour(
                0xffff, 0xffff, 0xffff,
            ))));
            queue.push_back(answer(QueryResponse::PrimaryDeviceAttribute));
            queue.push_back(CharEvent::from_check_exit());
            assert_eq!(
                read_initial_query_answers(&mut queue),
                Some(colour(0, 0, 0))
            );
            assert_eq!(queue.get_input_data().queue.len(), 1);
            queue.get_input_data_mut().queue.clear();
            queue.push_back(CharEvent::QueryResult(QueryResultEvent::Interrupted));
            assert_eq!(read_initial_query_answers(&mut queue), None);
        }

        /// Verifies: REQ-SHELL-278. Technique: partition. Oracle: invariant.
        ///
        /// Outside an interactive session, `commandline --showing-suggestion`
        /// reports no suggestion even while one is computed.
        #[test]
        fn showing_suggestion_is_false_outside_an_interactive_session() {
            with_reader("ech^", |reader| {
                reader.autosuggestion.text = L!("echo").to_owned();
                assert!(!reader.lend(reader_showing_suggestion));
            });
        }

        /// Verifies: REQ-SHELL-278. Technique: partition. Oracle: relation.
        ///
        /// An edit of the command line counts a new generation, by which a
        /// suggestion computed for an older line is told apart and dropped.
        #[test]
        fn generation_count_grows_with_every_edit() {
            with_reader("^", |reader| {
                let before = read_generation_count();
                reader.handle_readline_command(ReadlineCmd::BeginningOfLine);
                reader.insert_string(EditableLineTag::Commandline, "x".into());
                assert!(read_generation_count() > before);
            });
        }

        /// Verifies: REQ-SHELL-288. Technique: partition. Oracle: relation.
        ///
        /// An I/O error gives back the error number it carries, and an error
        /// without one gives the unknown error number.
        #[test]
        fn io_error_gives_back_its_error_number() {
            let carried = std::io::Error::from_raw_os_error(libc::EBADF);
            assert_eq!(errno_of(carried), nix::errno::Errno::EBADF);
            let bare = std::io::Error::other("no number");
            assert_eq!(errno_of(bare), nix::errno::Errno::UnknownErrno);
        }

        /// Verifies: REQ-SHELL-393. Technique: partition. Oracle: specification.
        ///
        /// No terminal query is sent inside Midnight Commander.
        #[test]
        fn terminal_queries_are_not_sent_inside_midnight_commander() {
            let mut environment = TestEnvironment::new();
            environment
                .vars
                .insert(L!("MC_SID").to_owned(), L!("1").to_owned());
            assert!(!querying_allowed(&environment));
        }

        /// Verifies: REQ-SHELL-278. Technique: decision-table. Oracle: specification.
        ///
        /// The interactive reader runs `fish_prompt` and `fish_right_prompt`
        /// with every editing feature on, autosuggestions as
        /// `fish_autosuggestion_enabled` and the transient prompt as
        /// `fish_transient_prompt` say.
        #[test]
        fn interactive_reader_takes_its_settings_from_the_variables() {
            let _serial = serial();
            test_init();
            let parser = &mut TestParser::new();
            let local = || ParserEnvSetMode::new(EnvMode::LOCAL);
            let conf = interactive_reader_config(parser);
            assert!(conf.autosuggest_ok);
            assert!(!conf.transient_prompt);
            parser.set_one(L!("fish_autosuggestion_enabled"), local(), "0".into());
            parser.set_one(L!("fish_transient_prompt"), local(), "1".into());
            let conf = interactive_reader_config(parser);
            assert!(!conf.autosuggest_ok);
            assert!(conf.transient_prompt);
            assert!(conf.complete_ok && conf.highlight_ok && conf.syntax_check_ok);
            assert!(conf.expand_abbrev_ok);
            assert_eq!(conf.event, L!("fish_prompt"));
            assert_eq!(conf.left_prompt_cmd, L!("fish_prompt"));
            assert_eq!(conf.right_prompt_cmd, L!("fish_right_prompt"));
        }

        /// Verifies: REQ-SHELL-391. Technique: decision-table. Oracle: specification.
        ///
        /// Stopped at a breakpoint, the interactive reader prompts with
        /// `fish_breakpoint_prompt` where it is defined, and no right prompt.
        #[test]
        fn breakpoint_prompt_replaces_the_prompts_at_a_breakpoint() {
            let _serial = serial();
            test_init();
            let parser = &mut TestParser::new();
            let block = parser.push_block(crate::parser::Block::breakpoint_block());
            let undefined = interactive_reader_config(parser);
            parser.eval(
                L!("function fish_breakpoint_prompt; echo '>>'; end"),
                &crate::io::IoChain::new(),
            );
            let defined = interactive_reader_config(parser);
            super::erase_functions(parser, "fish_breakpoint_prompt");
            parser.pop_block(block);
            assert_eq!(undefined.left_prompt_cmd, L!("fish_prompt"));
            assert_eq!(defined.left_prompt_cmd, L!("fish_breakpoint_prompt"));
            assert!(defined.right_prompt_cmd.is_empty());
        }
    }

    mod non_interactive_read {
        use std::io::Write;
        use std::os::fd::AsRawFd;

        use crate::builtins::STATUS_CMD_ERROR;
        use crate::env::Environment as _;
        use crate::io::IoChain;
        use crate::parser::Parser;
        use crate::prelude::*;
        use crate::reader::{read_ni, reader_read};
        use crate::tests::prelude::{TestParser, serial, test_init};

        /// The value of the global variable `name`, which the script set,
        /// and erases it.
        fn take_global(parser: &mut Parser, name: &str) -> Option<WString> {
            let name = WString::from_str(name);
            let value = parser
                .vars()
                .get(&name)
                .map(|variable| variable.as_string());
            let mut erase = L!("set -e -g ").to_owned();
            erase.push_utfstr(&name);
            parser.eval(&erase, &IoChain::new());
            value
        }

        /// Runs `body` with a test parser, under the serial lock.
        fn with_parser<R>(body: impl FnOnce(&mut Parser) -> R) -> R {
            let _serial = serial();
            test_init();
            let parser = &mut TestParser::new();
            body(parser)
        }

        /// Writes `contents` to a file of its own in a directory of its own,
        /// reads it as a script with `read_ni`, removes both by their names
        /// and returns the result.
        fn read_file(parser: &mut Parser, contents: &[u8]) -> Result<(), i32> {
            let directory = crate::tests::prelude::scratch_directory();
            let path = directory.path().join("script.fish");
            std::fs::write(&path, contents).unwrap();
            let file = std::fs::File::open(&path).unwrap();
            let result = read_ni(parser, file.as_raw_fd(), &IoChain::new());
            drop(file);
            std::fs::remove_file(&path).unwrap();
            result
        }

        /// Verifies: REQ-SHELL-286. Technique: partition. Oracle: specification.
        ///
        /// A script file is read whole and run, a leading UTF-8 byte order
        /// mark is dropped, and a script that fails to parse ends with
        /// status 1.
        #[test]
        fn script_file_is_run_without_its_byte_order_mark() {
            with_parser(|parser| {
                let script =
                    b"set -g aosh_read_plain one\nset -g aosh_read_plain $aosh_read_plain two\n";
                assert_eq!(read_file(parser, script), Ok(()));
                assert_eq!(
                    take_global(parser, "aosh_read_plain"),
                    Some(L!("one two").to_owned())
                );
                let marked = b"\xef\xbb\xbfset -g aosh_read_marked yes\n";
                assert_eq!(read_file(parser, marked), Ok(()));
                assert_eq!(
                    take_global(parser, "aosh_read_marked"),
                    Some(L!("yes").to_owned())
                );
                let long = format!("set -g aosh_read_long {}\n", "x".repeat(10_000));
                assert_eq!(read_file(parser, long.as_bytes()), Ok(()));
                assert_eq!(
                    take_global(parser, "aosh_read_long").map(|value| value.len()),
                    Some(10_000)
                );
                assert_eq!(read_file(parser, b"if true\n"), Err(STATUS_CMD_ERROR));
            });
        }

        /// Verifies: REQ-SHELL-286. Technique: partition. Oracle: specification.
        ///
        /// A script is read from a pipe until its writer closes it, through
        /// `reader_read`, which reads a descriptor that is no terminal
        /// without a prompt.
        #[test]
        fn script_from_a_pipe_is_read_until_its_end() {
            with_parser(|parser| {
                let (read_end, write_end) = nix::unistd::pipe().unwrap();
                let mut writer = std::fs::File::from(write_end);
                writer.write_all(b"set -g aosh_read_piped yes\n").unwrap();
                drop(writer);
                let result = reader_read(parser, read_end.as_raw_fd(), &IoChain::new());
                assert_eq!(result, Ok(()));
                assert_eq!(
                    take_global(parser, "aosh_read_piped"),
                    Some(L!("yes").to_owned())
                );
                assert!(!parser.libdata().exit_current_script);
            });
        }

        /// Verifies: REQ-SHELL-286. Technique: partition, fault-injection. Oracle: specification.
        ///
        /// A directory, a descriptor that is not open and one open only for
        /// writing cannot be read, and each ends with status 1.
        #[test]
        fn unreadable_input_ends_with_status_one() {
            with_parser(|parser| {
                let directory = crate::tests::prelude::scratch_directory();
                let opened = std::fs::File::open(directory.path()).unwrap();
                assert_eq!(
                    read_ni(parser, opened.as_raw_fd(), &IoChain::new()),
                    Err(STATUS_CMD_ERROR)
                );
                drop(opened);
                assert_eq!(
                    read_ni(parser, i32::MAX, &IoChain::new()),
                    Err(STATUS_CMD_ERROR)
                );
                let path = directory.path().join("write-only.fish");
                let write_only = std::fs::File::create(&path).unwrap();
                assert_eq!(
                    read_ni(parser, write_only.as_raw_fd(), &IoChain::new()),
                    Err(STATUS_CMD_ERROR)
                );
                drop(write_only);
                std::fs::remove_file(&path).unwrap();
            });
        }
    }
}
