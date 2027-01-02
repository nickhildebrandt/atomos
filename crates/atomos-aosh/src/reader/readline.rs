// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/reader/reader.rs`; split from the reader by
//! concern, its event handling split by kind, its raw calls safe and its tests
//! added.
//!
//! The read loop: reading one line with its bindings, executing it, and
//! deciding when the loop ends.

use std::{
    cell::OnceCell, io::BufReader, num::NonZeroUsize, ops::ControlFlow, sync::atomic::Ordering,
    time::Instant,
};

use atomos_aosh_common::{escape, exit_without_destructors, write_loop};
use atomos_aosh_sys::reader::set_terminal_attributes;
use atomos_aosh_wcstringutil::count_preceding_backslashes;
use libc::{STDIN_FILENO, STDOUT_FILENO};
use nix::{
    errno::Errno,
    fcntl,
    unistd::{self},
};
use nix::{
    fcntl::OFlag,
    sys::{
        signal::{self},
        stat::Mode,
        termios::Termios,
    },
    unistd::Pid as NullablePid,
};

use super::errno_of;
use super::{
    ENV_CMD_DURATION, EXIT_STATE, EditableLineTag, ExitState, READAHEAD_MAX, Reader,
    ReadlineLoopState,
    completion::{is_backslashed, replace_line_at_cursor},
    prompt::reader_write_title,
    reader_data_stack, reader_received_exit_signal,
    rendering::reader_save_screen_state,
    signal_safe_reader_set_exit_signal,
    terminal_modes::{set_shell_modes, term_donate, term_steal},
};
use crate::{
    common::get_program_name,
    env::{EnvMode, Environment},
    event,
    exec::exec_subshell,
    expand::expand_tilde,
    fd_readable_set::poll_fd_readable,
    fds::wopen_cloexec,
    flog::flog,
    function,
    history::{PersistenceMode, in_private_mode},
    input::{
        BackgroundColourQuery, CharEvent, CharInputStyle, CursorPositionQuery,
        CursorPositionQueryReason, ImplicitEvent, InputEventQueuer as _, InputEventQueuerExt as _,
        KeyInputEvent, QueryResponse, QueryResultEvent, ReadlineCmd, RecurrentQuery, TerminalQuery,
        stop_query,
    },
    io::IoChain,
    parse_constants::ParseIssue,
    parse_util::detect_parse_errors,
    parser::{EvalRes, Parser, ParserEnvSetMode},
    prelude::*,
    proc::{
        HAVE_PROC_STAT, is_interactive_session, job_reap, jobs_requiring_warning_on_exit,
        print_exit_warning_for_jobs, proc_update_jiffies,
    },
    screen::screen_force_clear_to_end,
    terminal::{
        Outputter,
        TerminalCommand::{
            DecrstAlternateScreenBuffer, DecsetAlternateScreenBuffer, QueryXtgettcap,
        },
    },
    termsize::{signal_safe_termsize_invalidate_tty, termsize_last},
    text_face::TextFace,
    threads::assert_is_main_thread,
    tokenizer::{TokFlags, TokenType, Tokenizer, tok_command},
    tty_handoff::{
        SCROLL_CONTENT_UP_TERMINFO_CODE, TtyHandoff, XTGETTCAP_QUERY_OS_NAME,
        get_tty_protocols_active,
    },
    wutil::perror_nix,
};

impl Reader<'_> {
    /// Reads a command to execute, respecting input bindings.
    ///
    /// `old_modes` are the terminal's modes from before the read, restored when
    /// it ends; `nchars`, where given, is the most characters the line may hold.
    /// Returns the command, or `None` if the shell was asked to cancel (for
    /// example by `SIGHUP`).
    pub(super) fn readline(
        &mut self,
        old_modes: Option<Termios>,
        nchars: Option<NonZeroUsize>,
    ) -> Option<WString> {
        // The handoff tells the reader it wrote, through the stack: each change of the
        // protocols runs lent.
        let mut tty = TtyHandoff::new(reader_save_screen_state);

        self.rls = Some(ReadlineLoopState::new());

        // Suppress fish_trace during executing key bindings.
        // This is simply to reduce noise.
        let _restore = self.parser().push_scope(|s| s.suppress_fish_trace = true);

        // If nchars_or_0 is positive, then that's the maximum number of chars. Otherwise keep it at
        // SIZE_MAX.
        self.rls_mut().nchars = nchars;

        // The command line before completion.
        self.cycle_command_line.clear();
        self.cycle_cursor_pos = 0;

        self.history_search.reset();

        // HACK: Use a simple \r for the first prompt, because if we're started with the terminal
        // it might not have settled, so the width is quite likely to be in flight.
        //
        // This means that `printf %s foo; fish` will overwrite the `foo`,
        // but that's a smaller problem than having the omitted newline char
        // appear constantly.
        if !self.first_prompt || !self.conf.read_prompt_str_is_empty {
            let trusted_width = (!self.first_prompt).then_some(termsize_last().width());
            self.screen.reset_abandoning_line(trusted_width);
        }
        self.first_prompt = false;

        if !self.conf.event.is_empty() {
            let name = self.conf.event.to_owned();
            self.with_parser(|parser| event::fire_generic(parser, name, vec![]));
        }
        self.exec_prompt(true, false);

        // Start out as initially dirty.
        self.force_exec_prompt_and_repaint = true;

        let queried = OnceCell::new();
        while !self.rls().finished && !check_exit_loop_maybe_warning(Some(self)) {
            if queried.set(()).is_ok() {
                self.query(RecurrentQuery {
                    cursor_position: Some(CursorPositionQuery::new(
                        CursorPositionQueryReason::NewPrompt,
                    )),
                    background_colour: Some(BackgroundColourQuery::default()),
                });
            }
            // Enable tty protocols while we read input.
            self.lend(|| tty.enable_tty_protocols());
            if self.handle_char_event(None).is_break() {
                break;
            }
        }

        // Disable tty protocols now that we're going to execute a command.
        self.lend(|| tty.disable_tty_protocols());

        self.present_line_for_execution();
        self.restore_terminal_after_reading(old_modes);
        let result = self
            .rls()
            .finished
            .then(|| self.command_line.text().to_owned());
        self.rls = None;
        self.lend(move || drop(tty));
        result
    }

    /// Leaves the screen as the read line is to stay while its command runs:
    /// the final prompt and line drawn, the autosuggestion and pager gone, and
    /// the cursor on the line after it.
    fn present_line_for_execution(&mut self) {
        if self.conf.transient_prompt {
            self.exec_prompt(true, true);
        }

        // Redraw the command line. This is what ensures the autosuggestion is hidden, etc. after the
        // user presses enter.
        if self.is_repaint_needed(None) || self.screen.scrolled || self.conf.inputfd != STDIN_FILENO
        {
            self.layout_and_repaint_before_execution();
        }

        // Finish syntax highlighting (but do not wait forever).
        if self.rls().finished {
            self.finish_highlighting_before_exec();
        }

        // Emit a newline so that the output is on the line after the command.
        // But do not emit a newline if the cursor has wrapped onto a new line all its own - see
        // fish-shell issue 6826.
        if !self.screen.cursor_is_wrapped_to_own_line() {
            _ = unistd::write(std::io::stdout(), b"\n");
        }

        // HACK: If stdin isn't the same terminal as stdout, we just moved the cursor.
        // For now, just reset it to the beginning of the line.
        if self.conf.inputfd != STDIN_FILENO {
            _ = write_loop(&STDOUT_FILENO, b"\r");
        }

        // Ensure we have no pager contents when we exit.
        if !self.pager.is_empty() {
            // Clear to end of screen to erase the pager contents.
            screen_force_clear_to_end();
            self.clear_pager();
        }
    }

    /// Restores the terminal's `old_modes` from before the read and its
    /// default text face, unless the shell has finished its exit handlers.
    fn restore_terminal_after_reading(&self, old_modes: Option<Termios>) {
        if EXIT_STATE.load(Ordering::Relaxed) != ExitState::FinishedHandlers as u8 {
            // The order of the conditions below is important. Try to restore the mode
            // in all cases, but only complain if interactive.
            if let Some(old_modes) = old_modes
                && let Err(error) =
                    set_terminal_attributes(self.conf.inputfd, &old_modes).map_err(errno_of)
                && is_interactive_session()
            {
                perror_nix("tcsetattr", error);
            }
            Outputter::stdoutput().borrow_mut().reset_text_face();
        }
    }

    /// Runs the binding's command `cmd` with the tty protocols disabled,
    /// keeping the last statuses as they were, so that a binding does not
    /// change `$status`.
    pub(super) fn eval_bind_cmd(&mut self, cmd: &wstr) {
        let last_statuses = self.parser().vars().last_statuses();
        // Disable TTY protocols while we run a bind command, because it may call out.
        let mut scoped_tty = TtyHandoff::new(reader_save_screen_state);
        // The command, and the handoff that tells the reader it wrote, reach the reader through
        // the stack: they run lent.
        self.with_parser(|parser| {
            scoped_tty.disable_tty_protocols();
            parser.eval(cmd, &IoChain::new());
            parser.set_last_statuses(last_statuses);
            drop(scoped_tty);
        });
    }

    /// Run a sequence of commands from an input binding.
    pub(super) fn run_input_command_scripts(&mut self, cmd: &wstr) {
        self.eval_bind_cmd(cmd);

        // Restore tty to shell modes.
        // Some input commands will take over the tty - see fish-shell issue 2114 for an example
        // where vim is invoked from a key binding. However we do NOT want to invoke term_donate(),
        // because that will enable ECHO mode, causing a race between new input and restoring the
        // mode (fish-shell issue 7770). So we leave the tty alone, run the commands in shell mode,
        // and then restore shell modes.
        set_shell_modes(STDIN_FILENO, "bind scripts");
        signal_safe_termsize_invalidate_tty();
    }

    /// Read normal characters, inserting them into the command line.
    /// Return the next unhandled event.
    pub(super) fn read_normal_chars(&mut self) -> Option<CharEvent> {
        let mut event_needing_handling = None;
        let limit = std::cmp::min(
            self.rls().nchars.map_or(usize::MAX, |nchars| {
                usize::from(nchars) - self.command_line_len()
            }),
            READAHEAD_MAX,
        );

        let mut accumulated_chars = WString::new();

        while accumulated_chars.len() < limit {
            let evt = self.read_char();
            let CharEvent::Key(kevt) = &evt else {
                event_needing_handling = Some(evt);
                break;
            };
            if !poll_fd_readable(self.conf.inputfd) {
                event_needing_handling = Some(evt);
                break;
            }
            if kevt.input_style == CharInputStyle::NotFirst
                && accumulated_chars.is_empty()
                && self.active_edit_line().1.position() == 0
            {
                // The cursor is at the beginning and nothing is accumulated, so skip this character.
                continue;
            }

            if let Some(cs) = kevt.key.text_to_insert() {
                accumulated_chars.extend(cs);
            }
        }

        if !accumulated_chars.is_empty() {
            let (elt, _el) = self.active_edit_line();
            self.insert_string(elt, accumulated_chars);

            // End paging upon inserting into the normal command line.
            if elt == EditableLineTag::Commandline {
                self.clear_pager();
            }

            // Since we handled a normal character, we don't have a last command.
            self.rls_mut().last_cmd = None;
        }

        event_needing_handling
    }

    /// Kicks off syntax highlighting and the autosuggestion's computing, and
    /// repaints if needed: the reader calls it before it waits for the next
    /// event.
    pub(super) fn colour_suggest_repaint_now(&mut self) {
        if self.conf.inputfd == STDIN_FILENO {
            self.update_autosuggestion();
            self.super_highlight_me_plenty();
        }
        if self.is_repaint_needed(None) {
            self.layout_and_repaint(L!("toplevel"));
        }
        self.force_exec_prompt_and_repaint = false;
    }

    /// Handles one event: `injected_event` where given, else the next one read
    /// from the input, inserting the ordinary characters read on the way.
    ///
    /// Returns `ControlFlow::Break` when the line has reached its character
    /// limit, so the read loop ends.
    pub(super) fn handle_char_event(
        &mut self,
        injected_event: Option<CharEvent>,
    ) -> ControlFlow<()> {
        if self.reset_loop_state {
            self.reset_loop_state = false;
            self.rls_mut().last_cmd = None;
            self.rls_mut().completion_action = None;
        }
        // Perhaps update the termsize. This is cheap if it has not changed.
        self.update_termsize();

        // Repaint as needed.
        self.colour_suggest_repaint_now();

        if self.is_at_character_limit() {
            // We've already hit the specified character limit.
            self.rls_mut().finished = true;
            return ControlFlow::Break(());
        }

        let event_needing_handling = injected_event.or_else(|| self.read_event_needing_handling());

        // If we ran `exit` anywhere, exit.
        let exit_current_script = self
            .with_parser(|parser| std::mem::take(&mut parser.libdata_mut().exit_current_script));
        self.exit_loop_requested |= exit_current_script;
        if self.exit_loop_requested {
            return ControlFlow::Continue(());
        }

        let Some(event_needing_handling) = event_needing_handling else {
            return ControlFlow::Continue(());
        };

        match event_needing_handling {
            CharEvent::Readline(readline_cmd_evt) => {
                self.handle_readline_event(readline_cmd_evt.cmd);
            }
            CharEvent::Command(command) => {
                self.run_input_command_scripts(&command);
            }
            CharEvent::Key(key_event) => self.handle_key_event(&key_event),
            CharEvent::Implicit(implicit_event) => self.handle_implicit_event(&implicit_event),
            CharEvent::QueryResult(query_result) => self.handle_query_result(query_result),
        }
        ControlFlow::Continue(())
    }

    /// Whether the line has reached the most characters the read allows.
    fn is_at_character_limit(&self) -> bool {
        self.rls()
            .nchars
            .is_some_and(|nchars| usize::from(nchars) <= self.command_line_len())
    }

    /// Reads ordinary characters into the command line until an event needs
    /// handling, which it returns, or until the line reaches its character
    /// limit, when it returns `None`.
    fn read_event_needing_handling(&mut self) -> Option<CharEvent> {
        loop {
            let event_needing_handling = self.read_normal_chars();
            if event_needing_handling.is_some() {
                break event_needing_handling;
            }
            if self.is_at_character_limit() {
                break None;
            }
        }
    }

    /// Handles the readline command `readline_cmd` of a binding, ending the
    /// pager and the history search where it ends them.
    fn handle_readline_event(&mut self, readline_cmd: ReadlineCmd) {
        if !matches!(
            self.rls().last_cmd,
            Some(ReadlineCmd::Yank | ReadlineCmd::YankPop)
        ) {
            self.rls_mut().yank_len = 0;
        }

        if readline_cmd == ReadlineCmd::Cancel && self.is_navigating_pager_contents() {
            self.clear_transient_edit();
        }

        // Clear the pager if necessary.
        let focused_on_search_field = self.active_edit_line_tag() == EditableLineTag::SearchField;
        if !self.history_search.active()
            && command_ends_paging(readline_cmd, focused_on_search_field)
        {
            self.clear_pager();
        }

        self.handle_readline_command(readline_cmd);

        if self.history_search.active() && command_ends_history_search(readline_cmd) {
            // "cancel" means to abort the whole thing, other ending commands mean to finish the
            // search.
            if readline_cmd == ReadlineCmd::Cancel {
                // Go back to the search string by simply undoing the history-search edit.
                self.clear_transient_edit();
            }
            self.history_search.reset();
            self.command_line_transient_edit = None;
        }

        if !command_only_affects_rendering(readline_cmd) {
            self.rls_mut().last_cmd = Some(readline_cmd);
        }
    }

    /// Inserts the ordinary character of `key_event` into the active line,
    /// unless it is a not-first character at the line's start.
    fn handle_key_event(&mut self, key_event: &KeyInputEvent) {
        if key_event.input_style == CharInputStyle::NotFirst
            && self.active_edit_line().1.position() == 0
        {
            // This character is skipped.
        } else {
            // Regular character.
            let (elt, _el) = self.active_edit_line();
            if let Some(cs) = key_event.key.text_to_insert() {
                self.insert_string(elt, WString::from_iter(cs));

                if elt == EditableLineTag::Commandline {
                    self.clear_pager();
                    // We end history search. We could instead update the search string.
                    self.history_search.reset();
                }
            }
        }
        self.rls_mut().last_cmd = None;
    }

    /// Handles an event with no user-visible representation: end of input,
    /// focus changes, a mouse click, and changes of the terminal's colour
    /// theme or window height.
    fn handle_implicit_event(&mut self, implicit_event: &ImplicitEvent) {
        use ImplicitEvent::{
            CheckExit, Eof, FocusIn, FocusOut, MouseLeft, NewColourTheme, NewWindowHeight,
        };
        match implicit_event {
            Eof => signal_safe_reader_set_exit_signal(libc::SIGHUP),
            CheckExit => (),
            FocusIn => {
                self.with_parser(|parser| {
                    event::fire_generic(parser, L!("fish_focus_in").to_owned(), vec![]);
                });
                self.save_screen_state();
            }
            FocusOut => {
                self.with_parser(|parser| {
                    event::fire_generic(parser, L!("fish_focus_out").to_owned(), vec![]);
                });
                self.save_screen_state();
            }
            MouseLeft(position) => {
                flog!(reader, "Mouse left click", position);
                self.mouse_left_click(*position);
            }
            NewColourTheme => {
                self.query(RecurrentQuery {
                    background_colour: Some(BackgroundColourQuery::default()),
                    ..Default::default()
                });
            }
            NewWindowHeight => {
                flog!(reader, "Handling window height change");
                self.query(RecurrentQuery {
                    cursor_position: Some(CursorPositionQuery::new(
                        CursorPositionQueryReason::WindowHeightChange,
                    )),
                    ..Default::default()
                });
            }
        }
    }

    /// Records the terminal's answer `query_result` in the recurrent query
    /// waiting for it; once the query is complete, applies its answers and
    /// stops it.
    fn handle_query_result(&mut self, query_result: QueryResultEvent) {
        use CursorPositionQueryReason::{NewPrompt, WindowHeightChange};
        use QueryResponse::{BackgroundColour, CursorPosition, PrimaryDeviceAttribute};
        use QueryResultEvent::{Interrupted, Response, Timeout};

        let query = self.blocking_query_mut();
        let query = match (query, query_result) {
            (Some(TerminalQuery::Initial), _) => unreachable!(
                "the initial query is answered and stopped by the terminal's start-up loop, \
                 before any reader reads an event"
            ),
            (
                Some(TerminalQuery::Recurrent(RecurrentQuery {
                    background_colour: Some(colour_query),
                    ..
                })),
                Response(BackgroundColour(background_colour)),
            ) => {
                colour_query.result = Some(background_colour);
                return;
            }
            (
                Some(TerminalQuery::Recurrent(RecurrentQuery {
                    cursor_position: Some(cursor_pos_query),
                    ..
                })),
                Response(CursorPosition(cursor_pos)),
            ) => {
                cursor_pos_query.result = Some(cursor_pos);
                return;
            }
            (
                Some(TerminalQuery::Recurrent(query_state)),
                Response(PrimaryDeviceAttribute) | Timeout | Interrupted,
            ) => {
                let query = query_state.clone();
                if let Some(cursor_pos_query) = query.cursor_position {
                    let cursor_pos = cursor_pos_query.result;
                    let reason = cursor_pos_query.reason;
                    let whence = match reason {
                        NewPrompt => "cursor position query on new prompt",
                        WindowHeightChange => "cursor position query on window height change",
                    };
                    let y = cursor_pos.map(|cursor_pos| match reason {
                        NewPrompt => cursor_pos.y,
                        WindowHeightChange => {
                            self.screen.command_line_y_given_cursor_y(cursor_pos.y)
                        }
                    });
                    self.screen.set_position_in_viewport(whence, y);
                }
                if let Some(background_colour_query) = query.background_colour
                    && let Some(background_colour) = &background_colour_query.result
                {
                    self.with_parser(|parser| parser.set_colour_theme(Some(background_colour)));
                }
                self.blocking_query_mut()
            }
            // A rogue reply.
            (_, _) => return,
        };
        let ok = stop_query(query);
        assert!(ok, "the recurrent query answered here is still set");
    }
}

/// Writes to `out` the terminal queries sent as DCS (`XTGETTCAP`): whether the
/// terminal can scroll its content up, and which operating system it runs on.
/// The answers arrive later as input events. Under GNU `screen` (`$STY` set,
/// or `$TERM` naming it) nothing is asked, a workaround for that terminal.
pub(super) fn query_capabilities_via_dcs(out: &mut Outputter, vars: &dyn Environment) {
    // TODO(term-workaround)
    if vars.get_unless_empty(L!("STY")).is_some()
        || vars.get_unless_empty(L!("TERM")).is_some_and(|term| {
            let term = &term.as_list()[0];
            term == "screen" || term == "screen-256color"
        })
    {
        return;
    }
    out.write_command(DecsetAlternateScreenBuffer); // Enable the alternative screen buffer.
    out.write_command(QueryXtgettcap(SCROLL_CONTENT_UP_TERMINFO_CODE));
    out.write_command(QueryXtgettcap(XTGETTCAP_QUERY_OS_NAME));
    out.write_command(DecrstAlternateScreenBuffer); // Disable the alternative screen buffer.
}

/// Returns whether the last token of `text` is a comment.
pub(super) fn text_ends_in_comment(text: &wstr) -> bool {
    Tokenizer::new(
        text,
        TokFlags {
            accept_unfinished: true,
            show_comments: true,
            ..Default::default()
        },
    )
    .last()
    .is_some_and(|token| token.type_ == TokenType::Comment)
}

impl Reader<'_> {
    /// Handles the `execute` readline command. This may mean inserting a
    /// newline if the command is unfinished. It may also set `finished` inside
    /// the readline loop's state.
    ///
    /// Returns `true` on success, `false` if there was an error, in which case
    /// the caller should fire the error event.
    pub(super) fn handle_execute(&mut self) -> bool {
        // Evaluate. If the current command is unfinished, or if the character is escaped
        // using a backslash, insert a newline.
        // If the user hits return while navigating the pager, it only clears the pager.
        if self.is_navigating_pager_contents() {
            let search_field = &self.pager.search_field_line;
            if self.history_pager.is_some() && self.pager.selected_completion_index.is_none() {
                let range = 0..self.command_line.len();
                let offset_from_end = search_field.len() - search_field.position();
                let mut cursor = self.command_line.position();
                let updated = replace_line_at_cursor(
                    self.command_line.text(),
                    &mut cursor,
                    search_field.text(),
                );
                self.replace_substring(EditableLineTag::Commandline, range, updated);
                self.command_line.set_position(cursor - offset_from_end);
            } else if self
                .pager
                .selected_completion(&self.current_page_rendering)
                .is_none()
            {
                let failed_search = search_field.text().to_owned();
                self.insert_string(EditableLineTag::Commandline, failed_search);
            }
            self.clear_pager();
            return true;
        }

        // The user may have hit return with pager contents, but while not navigating them.
        // Clear the pager in that event.
        self.clear_pager();

        // We only execute the command line.
        let elt = EditableLineTag::Commandline;
        let el = &mut self.command_line;

        // Allow backslash-escaped newlines.
        let mut continue_on_next_line = false;
        if el.position() >= el.len() {
            // We're at the end of the text and not in a comment (fish-shell issue 1225).
            continue_on_next_line =
                is_backslashed(el.text(), el.position()) && !text_ends_in_comment(el.text());
        } else {
            // Allow mid line split if the following character is whitespace (fish-shell
            // issue 613).
            if is_backslashed(el.text(), el.position())
                && el.text().as_char_slice()[el.position()].is_whitespace()
            {
                continue_on_next_line = true;
                // Check if the end of the line is backslashed (fish-shell issue 4467).
            } else if is_backslashed(el.text(), el.len()) && !text_ends_in_comment(el.text()) {
                // Move the cursor to the end of the line.
                el.set_position(el.len());
                continue_on_next_line = true;
            }
        }
        // If the conditions are met, insert a new line at the position of the cursor.
        if continue_on_next_line {
            self.insert_char(elt, '\n');
            return true;
        }

        // Expand the command line in preparation for execution.
        // to_exec is the command to execute; the command line itself has the command for history.
        let test_res = self.expand_for_execute();
        if let Err(issue) = test_res {
            if issue.error {
                return false;
            } else if issue.incomplete {
                self.insert_char(elt, '\n');
                return true;
            }
            unreachable!("a parse issue returned as an error has `error` or `incomplete` set");
        }

        // Delete any autosuggestion.
        self.autosuggestion.clear();

        self.add_to_history();
        self.rls_mut().finished = true;
        self.command_line.keep_position_for_next_edit();
        self.update_buff_pos(elt, Some(self.command_line_len()));
        true
    }

    /// Expands abbreviations before execution, replacing the command line with
    /// any abbreviations as needed.
    ///
    /// # Errors
    ///
    /// Returns the syntax check's issue: an incomplete command, for which the
    /// caller inserts a newline, or an error.
    pub(super) fn expand_for_execute(&mut self) -> Result<(), ParseIssue> {
        // Expand abbreviations at the cursor.
        // The first expansion is "user visible" and enters into history.
        let mut test_res = Ok(());

        // Syntax check before expanding abbreviations. We could consider relaxing this: a string may be
        // syntactically invalid but become valid after expanding abbreviations.
        if self.conf.syntax_check_ok {
            test_res = self.shell_test();
            if test_res.is_err_and(|issue| issue.error) {
                return test_res;
            }
        }

        // Exec abbreviations at the cursor.
        // Note we want to expand abbreviations even if incomplete.
        if self.expand_abbreviation_at_cursor(0) {
            // Trigger syntax highlighting as we are likely about to execute this command.
            self.super_highlight_me_plenty();
            if self.conf.syntax_check_ok {
                test_res = self.shell_test();
            }
        }
        test_res
    }

    /// The syntax check of the command line (`reader_shell_test`), the prompt repainted where it
    /// found an error, which it printed.
    fn shell_test(&mut self) -> Result<(), ParseIssue> {
        let result = reader_shell_test(self.parser(), self.command_line.text());
        if result.is_err_and(|issue| issue.error) {
            self.schedule_prompt_repaint();
        }
        result
    }
}

/// Returns whether the readline command `c` ends paging; the commands that edit
/// a line end it unless `focused_on_search_field`, when they edit the pager's
/// search field.
#[expect(
    clippy::match_same_arms,
    reason = "the arms list each command by what it does to paging, which a wildcard would hide"
)]
pub(super) fn command_ends_paging(c: ReadlineCmd, focused_on_search_field: bool) -> bool {
    #[expect(
        non_camel_case_types,
        reason = "`rl` is a short local alias that keeps the long lists of commands readable"
    )]
    type rl = ReadlineCmd;
    match c {
        rl::HistoryPrefixSearchBackward
        | rl::HistoryPrefixSearchForward
        | rl::HistorySearchBackward
        | rl::HistorySearchForward
        | rl::HistoryTokenSearchBackward
        | rl::HistoryTokenSearchForward
        | rl::HistoryLastTokenSearchBackward
        | rl::HistoryLastTokenSearchForward
        | rl::AcceptAutosuggestion
        | rl::DeleteOrExit
        | rl::CancelCommandline
        | rl::ClearCommandline
        | rl::Cancel =>
        // These commands always end paging.
        {
            true
        }
        rl::Complete
        | rl::CompleteAndSearch
        | rl::HistoryPager
        | rl::BackwardChar
        | rl::BackwardCharPassive
        | rl::ForwardChar
        | rl::ForwardCharPassive
        | rl::ForwardSingleChar
        | rl::UpLine
        | rl::DownLine
        | rl::Repaint
        | rl::SuppressAutosuggestion
        | rl::BeginningOfHistory
        | rl::EndOfHistory =>
        // These commands never end paging.
        {
            false
        }
        rl::Execute =>
        // Execute does end paging, but only executes if it was not paging. So it's handled
        // specially.
        {
            false
        }
        rl::BeginningOfLine
        | rl::EndOfLine
        | rl::ForwardBigwordVi
        | rl::ForwardWordVi
        | rl::KillBigwordVi
        | rl::KillWordVi
        | rl::ForwardWordEmacs
        | rl::ForwardBigwordEmacs
        | rl::KillWordEmacs
        | rl::KillBigwordEmacs
        | rl::BackwardWord
        | rl::BackwardBigword
        | rl::ForwardToken
        | rl::BackwardToken
        | rl::NextdOrForwardWordEmacs
        | rl::PrevdOrBackwardWord
        | rl::DeleteChar
        | rl::BackwardDeleteChar
        | rl::KillLine
        | rl::Yank
        | rl::YankPop
        | rl::BackwardKillLine
        | rl::KillWholeLine
        | rl::KillInnerLine
        | rl::KillToken
        | rl::BackwardKillWord
        | rl::BackwardKillPathComponent
        | rl::BackwardKillBigword
        | rl::BackwardKillToken
        | rl::SelfInsert
        | rl::GetKey
        | rl::SelfInsertNotFirst
        | rl::TransposeChars
        | rl::TransposeWords
        | rl::UpcaseWord
        | rl::DowncaseWord
        | rl::CapitaliseWord
        | rl::BeginningOfBuffer
        | rl::EndOfBuffer
        | rl::Undo
        | rl::Redo =>
        // These commands operate on the search field if that's where the focus is.
        {
            !focused_on_search_field
        }
        _ => false,
    }
}

/// Returns whether the readline command `c` ends the history search.
pub(super) fn command_ends_history_search(c: ReadlineCmd) -> bool {
    #[expect(
        non_camel_case_types,
        reason = "`rl` is a short local alias that keeps the long lists of commands readable"
    )]
    type rl = ReadlineCmd;
    !matches!(
        c,
        rl::HistoryPrefixSearchBackward
            | rl::HistoryPrefixSearchForward
            | rl::HistorySearchBackward
            | rl::HistorySearchForward
            | rl::HistoryTokenSearchBackward
            | rl::HistoryTokenSearchForward
            | rl::HistoryLastTokenSearchBackward
            | rl::HistoryLastTokenSearchForward
            | rl::HistoryDelete
            | rl::HistoryPagerDelete
            | rl::BeginningOfHistory
            | rl::EndOfHistory
            | rl::ScrollbackPush
            | rl::ClearScreenAndRepaint
            | rl::Repaint
            | rl::ForceRepaint
    )
}

/// Returns whether the readline command `c` only redraws the screen, so that
/// it does not count as the last command for the next one.
pub(super) fn command_only_affects_rendering(c: ReadlineCmd) -> bool {
    #[expect(
        non_camel_case_types,
        reason = "`rl` is a short local alias that keeps the long lists of commands readable"
    )]
    type rl = ReadlineCmd;
    matches!(
        c,
        rl::ClearScreenAndRepaint | rl::ForceRepaint | rl::RepaintMode | rl::Repaint
    )
}

/// Returns whether the shell believes itself to be orphaned, with its process
/// group `shell_pgid`. `loop_count` is how many times it has tried to stop
/// itself via `SIGTTIN`.
pub(super) fn check_for_orphaned_process(loop_count: usize, shell_pgid: NullablePid) -> bool {
    let mut we_think_we_are_orphaned = false;
    // Try kill-0'ing the process whose pid corresponds to our process group ID. It's possible this
    // will fail because we don't have permission to signal it. But more likely it will fail because
    // it no longer exists, and we are orphaned.
    if loop_count % 64 == 0 && signal::kill(shell_pgid, None) == Err(Errno::ESRCH) {
        we_think_we_are_orphaned = true;
    }

    // Try reading from the tty; if we get EIO we are orphaned. This is sort of bad because it
    // may block.
    if !we_think_we_are_orphaned && loop_count % 128 == 0 {
        // The controlling terminal's name: `/dev/tty` is, in every process, a
        // synonym for its controlling terminal (POSIX), the path `ctermid(3)`
        // gives on Linux.
        let tty = c"/dev/tty";

        // Open the tty. Presumably this is stdin, but maybe not?
        let tty_fd = match fcntl::open(tty, OFlag::O_RDONLY | OFlag::O_NONBLOCK, Mode::empty()) {
            Ok(fd) => fd,
            Err(error) => {
                perror_nix("open", error);
                exit_without_destructors(1);
            }
        };

        let mut byte = [0_u8];
        if nix::unistd::read(tty_fd, &mut byte).is_err_and(|error| error == nix::errno::Errno::EIO)
        {
            we_think_we_are_orphaned = true;
        }
    }

    // Just give up if we've done it a lot times.
    if loop_count > 4096 {
        we_think_we_are_orphaned = true;
    }

    we_think_we_are_orphaned
}

/// Runs the command `cmd` with the correct terminal modes, taking care to
/// perform job notification, set the title, and so on.
///
/// # Panics
///
/// Panics if the tty protocols are still active: the caller must disable
/// them before running a command.
pub(super) fn reader_run_command(parser: &mut Parser, cmd: &wstr) -> EvalRes {
    assert!(
        !get_tty_protocols_active(),
        "TTY protocols should not be active"
    );
    let ft = tok_command(cmd);

    // Provide values for `status current-command` and `status current-commandline`.
    if !ft.is_empty() {
        parser.libdata_mut().status_vars.command = ft.clone();
        parser.libdata_mut().status_vars.commandline = cmd.to_owned();
        // Also provide a value for the deprecated fish 2.0 $_ variable.
        parser.set_one(L!("_"), ParserEnvSetMode::new(EnvMode::GLOBAL), ft.clone());
    }

    reader_write_title(cmd, parser, true);
    Outputter::stdoutput()
        .borrow_mut()
        .set_text_face(TextFace::terminal_default());
    term_donate(false);

    let time_before = Instant::now();
    let eval_res = parser.eval(cmd, &IoChain::new());
    job_reap(parser, true, None);

    // Update the execution duration if and only if a command is requested for execution
    // (fish-shell issue 4926).
    if !ft.is_empty() {
        let time_after = Instant::now();
        let duration = time_after.duration_since(time_before);
        parser.set_one(
            ENV_CMD_DURATION,
            ParserEnvSetMode::new(EnvMode::UNEXPORT),
            duration.as_millis().to_wstring(),
        );
    }

    term_steal(eval_res.status.is_success());

    // Provide a value for `status current-command`.
    parser.libdata_mut().status_vars.command = get_program_name().to_owned();
    // Also provide a value for the deprecated fish 2.0 $_ variable.
    parser.set_one(
        L!("_"),
        ParserEnvSetMode::new(EnvMode::GLOBAL),
        get_program_name().to_owned(),
    );
    // Provide a value for `status current-commandline`.
    parser.libdata_mut().status_vars.commandline = L!("").to_owned();

    if *HAVE_PROC_STAT {
        proc_update_jiffies(parser);
    }

    eval_res
}

/// Checks the syntax of the command line `bstr`, printing the parser's
/// backtrace of an error and scheduling a repaint of the prompt.
///
/// # Errors
///
/// Returns the parse issue: an error, or a command that is incomplete.
pub(super) fn reader_shell_test(parser: &Parser, bstr: &wstr) -> Result<(), ParseIssue> {
    let mut errors = vec![];
    let res = detect_parse_errors(bstr, Some(&mut errors), /*accept_incomplete=*/ true);

    if res.is_err_and(|issue| issue.error) {
        let mut error_desc = parser.get_backtrace(bstr, &errors);

        // Ensure we end with a newline. Also add an initial newline, because it's likely the user
        // just hit enter and so there's junk on the current line.
        if !error_desc.ends_with('\n') {
            error_desc.push('\n');
        }
        eprintf!("\n%s", error_desc);
    }
    res
}

impl Reader<'_> {
    /// Imports history from other shells (bash's `$HISTFILE`) while the shell's
    /// own default history is still empty.
    pub(super) fn import_history_if_necessary(&mut self) {
        // Import history from bash, etc. if our current history is still empty and is the default
        // history.
        if !self.history.is_empty() || !self.history.is_default() {
            return;
        }

        // Try opening a bash file. We make an effort to respect $HISTFILE; this isn't very complete
        // (AFAIK it doesn't have to be exported), and to really get this right we ought to ask bash
        // itself. But this is better than nothing.
        let var = self.vars().get(L!("HISTFILE"));
        let mut path = var.map_or_else(|| L!("~/.bash_history").to_owned(), |var| var.as_string());
        expand_tilde(&mut path, self.vars());

        let Ok(file) = wopen_cloexec(
            &path,
            atomos_syscall::fs::OFlags::RDONLY,
            atomos_syscall::fs::Mode::empty(),
        ) else {
            return;
        };
        self.history.populate_from_bash(BufReader::new(file));
    }

    /// Returns whether the command line `text`, which is not empty, is to be
    /// saved in the history: as `fish_should_add_to_history` answers where it
    /// is defined, else unless it starts with a space.
    pub(super) fn should_add_to_history(&mut self, text: &wstr) -> bool {
        // The function runs fish script, which reaches the reader.
        self.with_parser(|parser| {
            if !function::exists(L!("fish_should_add_to_history"), parser) {
                // The historical behaviour: if the command starts with a space we don't save it.
                return text.as_char_slice()[0] != ' ';
            }

            let mut cmd: WString = L!("fish_should_add_to_history ").into();
            cmd.push_utfstr(&escape(text));
            let _not_interactive = parser.push_scope(|s| s.is_interactive = false);

            exec_subshell(&cmd, parser, None, /*apply_exit_status=*/ false).is_ok()
        })
    }

    /// Adds the current command line's contents to the history.
    pub(super) fn add_to_history(&mut self) {
        if self.conf.in_silent_mode {
            return;
        }

        // The historical behaviour is to trim trailing spaces, unless escaped
        // (fish-shell issue 7661).
        let mut text = self.command_line.text().to_owned();
        while text
            .chars()
            .next_back()
            .is_some_and(|c| matches!(c, ' ' | '\n'))
            && count_preceding_backslashes(&text, text.len() - 1) % 2 == 0
        {
            text.pop();
        }

        // Remove ephemeral items - even if the text is empty.
        self.history.remove_ephemeral_items();
        if text.is_empty() {
            return;
        }

        // Mark this item as ephemeral if should_add_to_history says no (fish-shell issue 615).
        let mode = if !self.should_add_to_history(&text) {
            PersistenceMode::Ephemeral
        } else if in_private_mode(self.vars()) {
            PersistenceMode::Memory
        } else {
            PersistenceMode::Disk
        };
        self.history
            .add_pending_with_file_detection(&text, &self.parser().variables, mode);
    }

    /// Checks whether there are background jobs the user has not been warned
    /// about. If so, prints a warning and returns `true`; otherwise returns
    /// `false`.
    pub(super) fn try_warn_on_background_jobs(&mut self) -> bool {
        assert_is_main_thread();
        // Have we already warned?
        if self.did_warn_for_bg_jobs {
            return false;
        }
        // Are we the top-level reader?
        if reader_data_stack().len() > 1 {
            return false;
        }
        // Do we have background jobs?
        let bg_jobs = jobs_requiring_warning_on_exit(self.parser());
        if bg_jobs.is_empty() {
            return false;
        }
        // Print the warning! It asks the reader for a repaint through the stack.
        self.lend(|| print_exit_warning_for_jobs(&bg_jobs));
        self.did_warn_for_bg_jobs = true;
        true
    }
}

/// Checks whether the reader loop of `data` should exit: on an exit signal, or
/// on a requested exit, unless background jobs are first warned about.
/// Returns `true` if the loop should exit.
#[expect(
    clippy::must_use_candidate,
    reason = "callers ask it for its warning on background jobs and may ignore the answer"
)]
pub fn check_exit_loop_maybe_warning(data: Option<&mut Reader>) -> bool {
    if reader_received_exit_signal() {
        return true;
    }

    // Check if an exit is requested.
    let Some(data) = data else {
        return false;
    };
    if !data.exit_loop_requested {
        return false;
    }

    if data.try_warn_on_background_jobs() {
        data.exit_loop_requested = false;
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::super::Reader;
    use super::super::tests::{erase_functions, quiet_terminal, with_cursor_marked, with_reader};
    use crate::input::{CharEvent, ReadlineCmd};

    /// Runs `body` on a reader whose command line is `before` (the cursor
    /// at `^`), with no title written and no terminal query sent.
    fn with_quiet_reader<R>(before: &str, body: impl FnOnce(&mut Reader<'_>) -> R) -> R {
        with_reader(before, |reader| {
            reader.with_parser(quiet_terminal);
            let result = body(reader);
            reader.with_parser(|parser| {
                erase_functions(parser, "fish_title");
            });
            result
        })
    }

    /// The readline command `command` as an event.
    fn readline_event(command: ReadlineCmd) -> CharEvent {
        CharEvent::from_readline(command, vec![])
    }

    mod command_tables {
        use super::super::{
            command_ends_history_search, command_ends_paging, command_only_affects_rendering,
            text_ends_in_comment,
        };
        use crate::input::ReadlineCmd;
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-277. Technique: decision-table. Oracle: specification.
        ///
        /// `cancel` closes the pager, the pager's own commands and `execute`
        /// keep it, and an editing command ends it unless the pager's search
        /// field has the focus.
        #[test]
        fn editing_commands_end_paging_unless_the_search_field_has_focus() {
            for (command, on_command_line, on_search_field) in [
                (ReadlineCmd::Cancel, true, true),
                (ReadlineCmd::HistorySearchBackward, true, true),
                (ReadlineCmd::Complete, false, false),
                (ReadlineCmd::Repaint, false, false),
                (ReadlineCmd::Execute, false, false),
                (ReadlineCmd::BackwardKillWord, true, false),
                (ReadlineCmd::Undo, true, false),
                (ReadlineCmd::ForwardJump, false, false),
            ] {
                assert_eq!(command_ends_paging(command, false), on_command_line);
                assert_eq!(command_ends_paging(command, true), on_search_field);
            }
        }

        /// Verifies: REQ-SHELL-276. Technique: decision-table. Oracle: invariant.
        ///
        /// The history search goes on through its own commands and the
        /// repaints, and any other command ends it; only the repaints leave
        /// the last command as it was.
        #[test]
        fn history_search_ends_on_any_but_its_own_commands() {
            for (command, ends_search, only_rendering) in [
                (ReadlineCmd::HistorySearchBackward, false, false),
                (ReadlineCmd::HistoryPrefixSearchForward, false, false),
                (ReadlineCmd::HistoryDelete, false, false),
                (ReadlineCmd::Repaint, false, true),
                (ReadlineCmd::ForceRepaint, false, true),
                (ReadlineCmd::ClearScreenAndRepaint, false, true),
                (ReadlineCmd::RepaintMode, true, true),
                (ReadlineCmd::Cancel, true, false),
                (ReadlineCmd::Execute, true, false),
                (ReadlineCmd::BackwardChar, true, false),
            ] {
                assert_eq!(command_ends_history_search(command), ends_search);
                assert_eq!(command_only_affects_rendering(command), only_rendering);
            }
        }

        /// Verifies: REQ-SHELL-283. Technique: partition. Oracle: invariant.
        ///
        /// A line ends in a comment when its last token is one; a hash
        /// inside quotes or a word is no comment.
        #[test]
        fn line_ends_in_a_comment_only_when_its_last_token_is_one() {
            for (text, expected) in [
                ("echo hi # note", true),
                ("# only a note", true),
                ("echo hi", false),
                ("echo '#quoted'", false),
                ("echo a#b", false),
                ("", false),
            ] {
                assert_eq!(text_ends_in_comment(&WString::from_str(text)), expected);
            }
        }
    }

    mod execute {
        use super::super::super::EditableLineTag;
        use super::super::super::tests::{with_cursor_marked, with_reader};
        use super::super::reader_shell_test;
        use crate::abbrs::{Abbreviation, Position, with_abbrs_mut};
        use crate::input::ReadlineCmd;
        use crate::prelude::*;

        /// Runs `execute` on the line `before` (the cursor at `^`), and gives
        /// the line after it and whether the read finished.
        fn executed(before: &str) -> (String, bool) {
            with_reader(before, |reader| {
                reader.conf.syntax_check_ok = true;
                reader.handle_readline_command(ReadlineCmd::Execute);
                (with_cursor_marked(reader), reader.rls().finished)
            })
        }

        /// Verifies: REQ-SHELL-283. Technique: decision-table. Oracle: specification.
        ///
        /// `execute` on an incomplete line (an open block or quote, an
        /// escaped line end) inserts a newline instead of running it, and
        /// finishes the read of a complete line.
        #[test]
        fn execute_inserts_a_newline_into_an_incomplete_line() {
            for (before, after, finished) in [
                ("echo \\^", "echo \\\n^", false),
                ("echo 'abc^", "echo 'abc\n^", false),
                ("begin^", "begin\n^", false),
                ("echo a\\^ b", "echo a\\\n^ b", false),
                ("ec^ho \\", "echo \\\n^", false),
                ("echo hi^", "echo hi^", true),
                ("ec^ho hi", "echo hi^", true),
            ] {
                assert_eq!(
                    executed(before),
                    (after.to_owned(), finished),
                    "line {before:?}"
                );
            }
        }

        /// Verifies: REQ-SHELL-283. Technique: partition. Oracle: specification.
        ///
        /// A line with a syntax error is neither run nor changed.
        #[test]
        fn execute_leaves_a_line_with_a_syntax_error_alone() {
            assert_eq!(executed("echo )^"), ("echo )^".to_owned(), false));
        }

        /// Verifies: REQ-SHELL-283. Technique: partition. Oracle: specification.
        ///
        /// A complete line that runs is added to the history, without its
        /// trailing blanks unless they are escaped; a silent read adds
        /// nothing.
        #[test]
        fn executed_line_is_added_to_the_history() {
            let newest = |before: &str, silent: bool| {
                with_reader(before, |reader| {
                    reader.conf.in_silent_mode = silent;
                    reader.history.clear();
                    reader.handle_readline_command(ReadlineCmd::Execute);
                    reader.history.resolve_pending();
                    let newest = reader
                        .history
                        .item_at_index(1)
                        .map(|item| item.str().to_string());
                    reader.history.clear();
                    newest
                })
            };
            assert_eq!(newest("echo hi^", false), Some("echo hi".to_owned()));
            assert_eq!(newest("echo hi  ^", false), Some("echo hi".to_owned()));
            assert_eq!(newest("echo hi\\ ^", false), Some("echo hi\\ ".to_owned()));
            assert_eq!(newest("echo secret^", true), None);
            assert_eq!(newest("  ^", false), None);
            let private = with_reader("echo private^", |reader| {
                reader.with_parser(|parser| {
                    parser.set_one(
                        L!("fish_private_mode"),
                        crate::parser::ParserEnvSetMode::new(crate::env::EnvMode::LOCAL),
                        L!("1").to_owned(),
                    )
                });
                reader.history.clear();
                reader.handle_readline_command(ReadlineCmd::Execute);
                reader.history.resolve_pending();
                let kept = reader.history.get_history();
                reader.history.clear();
                kept
            });
            assert_eq!(private, [L!("echo private").to_owned()]);
        }

        /// Verifies: REQ-SHELL-283. Technique: partition. Oracle: invariant.
        ///
        /// A line starting with a space is gone once the next line is added, and
        /// `fish_should_add_to_history` decides where it is defined.
        #[test]
        fn line_starting_with_a_space_is_not_kept_in_the_history() {
            with_reader("^", |reader| {
                assert!(!reader.should_add_to_history(L!(" echo hidden")));
                assert!(reader.should_add_to_history(L!("echo shown")));
                reader.with_parser(|parser| {
                    parser.eval(
                    L!(
                        "function fish_should_add_to_history; string match -q 'keep*' -- $argv; end"
                    ),
                    &crate::io::IoChain::new(),
                )
                });
                reader.history.clear();
                for line in [" echo hidden", "echo next"] {
                    reader.set_command_line_and_position(
                        EditableLineTag::Commandline,
                        line.into(),
                        line.len(),
                    );
                    reader.add_to_history();
                }
                reader.history.resolve_pending();
                let kept = reader.history.get_history();
                reader.history.clear();
                assert_eq!(kept, [L!("echo next").to_owned()]);
                assert!(reader.should_add_to_history(L!("keep this")));
                assert!(!reader.should_add_to_history(L!("drop this")));
                reader.with_parser(|parser| {
                    super::super::super::tests::erase_functions(
                        parser,
                        "fish_should_add_to_history",
                    );
                });
                reader.import_history_if_necessary();
            });
        }

        /// Verifies: REQ-SHELL-283. Technique: partition. Oracle: specification.
        ///
        /// The syntax check finds a complete line, an incomplete one and one
        /// with an error.
        #[test]
        fn syntax_check_tells_complete_incomplete_and_wrong_lines_apart() {
            with_reader("^", |reader| {
                assert_eq!(reader_shell_test(reader.parser(), L!("echo hi")), Ok(()));
                let incomplete = reader_shell_test(reader.parser(), L!("begin")).unwrap_err();
                assert!(incomplete.incomplete && !incomplete.error);
                let wrong = reader_shell_test(reader.parser(), L!("echo )")).unwrap_err();
                assert!(wrong.error);
            });
        }

        /// Verifies: REQ-SHELL-281. Technique: partition. Oracle: specification.
        ///
        /// `execute` after a word that is an abbreviation in command position
        /// expands it before the line runs.
        #[test]
        fn execute_expands_an_abbreviation_before_running() {
            let name = L!("aoshreadtestabbr");
            for syntax_check in [true, false] {
                with_reader("aoshreadtestabbr^", |reader| {
                    reader.conf.expand_abbrev_ok = true;
                    reader.conf.syntax_check_ok = syntax_check;
                    with_abbrs_mut(|abbreviations| {
                        abbreviations.add(Abbreviation::new(
                            name.to_owned(),
                            name.to_owned(),
                            L!("echo expanded").to_owned(),
                            Position::Command,
                            false,
                        ));
                    });
                    reader.handle_readline_command(ReadlineCmd::Execute);
                    let after = (with_cursor_marked(reader), reader.rls().finished);
                    with_abbrs_mut(|abbreviations| abbreviations.erase(name, &[]));
                    assert_eq!(after, ("echo expanded^".to_owned(), true));
                });
            }
        }

        /// Verifies: REQ-SHELL-277. Technique: scenario. Oracle: invariant.
        ///
        /// `execute` in the history pager with no item selected puts the
        /// search field's text into the command line and closes the pager
        /// without running anything.
        #[test]
        fn execute_in_the_history_pager_takes_the_search_text() {
            with_reader("old^", |reader| {
                reader.history_pager = Some(0..0);
                reader.pager.search_field_line.push_edit(
                    crate::editable_line::Edit::new(0..0, "needle".into()),
                    false,
                );
                reader.handle_readline_command(ReadlineCmd::Execute);
                assert_eq!(with_cursor_marked(reader), "needle^");
                assert!(reader.history_pager.is_none());
                assert!(!reader.rls().finished);
                assert_eq!(reader.active_edit_line_tag(), EditableLineTag::Commandline);
            });
        }

        /// Verifies: REQ-SHELL-280. Technique: partition. Oracle: invariant.
        ///
        /// `execute` while a completion in the pager is selected only closes
        /// the pager, leaving the line as it is and running nothing.
        #[test]
        fn execute_while_navigating_the_pager_only_closes_it() {
            with_reader("ec^", |reader| {
                let completions = [crate::complete::Completion::from_completion("ho".into())];
                reader.pager.set_completions(&completions, true);
                reader.pager.selected_completion_index = Some(0);
                reader
                    .pager
                    .search_field_line
                    .push_edit(crate::editable_line::Edit::new(0..0, "zz".into()), false);
                reader.handle_readline_command(ReadlineCmd::Execute);
                assert_eq!(with_cursor_marked(reader), "ec^");
                assert!(reader.pager.is_empty());
                assert!(!reader.rls().finished);
            });
        }
    }

    mod read_loop {
        use std::num::NonZeroUsize;
        use std::os::fd::{AsFd, AsRawFd};

        use atomos_aosh_wcstringutil::StringFuzzyMatch;
        use nix::sys::termios::{LocalFlags, tcgetattr};

        use super::super::super::terminal_modes::{
            set_shell_modes_temporarily, term_fix_shell_modes,
        };
        use super::super::super::tests::pseudo_terminal;
        use super::super::check_exit_loop_maybe_warning;
        use super::{readline_event, with_cursor_marked, with_quiet_reader};
        use crate::common::shell_modes;
        use crate::complete::{CompleteFlags, Completion};
        use crate::input::{CharEvent, CharInputStyle, ImplicitEvent, ReadlineCmd};
        use crate::key::ViewportPosition;
        use crate::pager::SelectionMotion;
        use crate::prelude::*;
        use crate::reader::{fake_scoped_reader, reader_readline};
        use crate::tests::prelude::TestParser;

        /// Verifies: REQ-SHELL-283. Technique: scenario. Oracle: specification.
        ///
        /// A read ended by `execute` gives back the complete line, and the
        /// read's loop state is gone after it.
        #[test]
        fn read_ended_by_execute_gives_back_the_line() {
            with_quiet_reader("echo hi^", |reader| {
                reader.conf.event = L!("aosh_read_test_event");
                reader.conf.transient_prompt = true;
                reader.conf.read_prompt_str_is_empty = true;
                reader
                    .input_data
                    .queue_char(readline_event(ReadlineCmd::BeginningOfLine));
                reader
                    .input_data
                    .queue_char(readline_event(ReadlineCmd::Execute));
                let line = reader.readline(None, NonZeroUsize::new(50));
                assert_eq!(line, Some(L!("echo hi").to_owned()));
                assert!(reader.rls.is_none());
            });
        }

        /// Verifies: REQ-SHELL-394. Technique: boundary. Oracle: invariant.
        ///
        /// A read limited to as many characters as the line holds ends at
        /// once with the line.
        #[test]
        fn read_at_its_character_limit_ends_at_once() {
            with_quiet_reader("ab^", |reader| {
                let line = reader.readline(None, NonZeroUsize::new(2));
                assert_eq!(line, Some(L!("ab").to_owned()));
                let line = reader
                    .with_parser(|parser| reader_readline(parser, None, NonZeroUsize::new(1)));
                assert_eq!(line, Some(L!("ab").to_owned()));
            });
        }

        /// Verifies: REQ-SHELL-285. Technique: state-transition. Oracle: observation.
        ///
        /// The terminal holds the shell's modes while the shell reads, and
        /// gets its former modes back when the read ends, here on a request
        /// to exit, which gives back no line.
        #[test]
        fn read_restores_the_terminal_modes_it_found() {
            with_quiet_reader("^", |reader| {
                let (_controller, terminal) = pseudo_terminal();
                let before = tcgetattr(terminal.as_fd()).unwrap();
                let mut modes = before.clone();
                term_fix_shell_modes(&mut modes);
                let former_shell_modes = std::mem::replace(&mut *shell_modes(), modes.clone());
                reader.conf.inputfd = terminal.as_raw_fd();
                let former = set_shell_modes_temporarily(terminal.as_raw_fd());
                let during = tcgetattr(terminal.as_fd()).unwrap();
                reader.exit_loop_requested = true;
                let line = reader.readline(former.clone(), None);
                let after = tcgetattr(terminal.as_fd()).unwrap();
                reader.conf.inputfd = -1;
                reader.exit_loop_requested = true;
                reader
                    .pager
                    .set_completions(&[Completion::from_completion("x".into())], true);
                let unrestorable = reader.readline(former, None);
                assert!(reader.pager.is_empty());
                reader.conf.inputfd = 0;
                reader.exit_loop_requested = true;
                let from_standard_input = reader.readline(None, None);
                reader.conf.inputfd = -1;
                assert_eq!(from_standard_input, None);
                *shell_modes() = former_shell_modes;
                assert!(
                    !during
                        .local_flags
                        .contains(LocalFlags::ECHO | LocalFlags::ICANON)
                );
                assert_eq!(line, None);
                assert_eq!(unrestorable, None);
                assert_eq!(after.local_flags, before.local_flags);
                assert_eq!(after.input_flags, before.input_flags);
                assert_eq!(after.output_flags, before.output_flags);
            });
        }

        /// Verifies: REQ-SHELL-287. Technique: state-transition. Oracle: invariant.
        ///
        /// After `exit` ran in a binding the next event is not handled and
        /// the loop is asked to end, which it does with no job to warn of.
        #[test]
        fn exit_from_a_binding_ends_the_read_loop() {
            with_quiet_reader("ab^c", |reader| {
                assert!(!check_exit_loop_maybe_warning(None));
                assert!(!check_exit_loop_maybe_warning(Some(&mut *reader)));
                reader.with_parser(|parser| parser.libdata_mut().exit_current_script = true);
                let flow =
                    reader.handle_char_event(Some(readline_event(ReadlineCmd::BeginningOfLine)));
                assert!(flow.is_continue());
                assert_eq!(with_cursor_marked(reader), "ab^c");
                assert!(reader.exit_loop_requested);
                assert!(!reader.parser().libdata().exit_current_script);
                assert!(check_exit_loop_maybe_warning(Some(&mut *reader)));
                reader.did_warn_for_bg_jobs = true;
                assert!(!reader.try_warn_on_background_jobs());
                reader.did_warn_for_bg_jobs = false;
                let other = &mut TestParser::new();
                let inner = fake_scoped_reader(other);
                assert!(!reader.try_warn_on_background_jobs());
                drop(inner);
            });
        }

        /// Verifies: REQ-SHELL-267. Technique: state-transition. Oracle: invariant.
        ///
        /// A reset of the loop state forgets the last command; a yank's
        /// length is kept only right after a yank, and a repaint is not
        /// remembered as the last command.
        #[test]
        fn loop_state_remembers_the_last_editing_command_only() {
            with_quiet_reader("ab^", |reader| {
                reader.rls_mut().last_cmd = Some(ReadlineCmd::Yank);
                reader.rls_mut().yank_len = 2;
                reader.reset_loop_state = true;
                _ = reader.handle_char_event(Some(readline_event(ReadlineCmd::Repaint)));
                assert!(!reader.reset_loop_state);
                assert_eq!(reader.rls().last_cmd, None);
                assert_eq!(reader.rls().yank_len, 0);
                reader.rls_mut().last_cmd = Some(ReadlineCmd::Yank);
                reader.rls_mut().yank_len = 2;
                _ = reader.handle_char_event(Some(readline_event(ReadlineCmd::BeginningOfLine)));
                assert_eq!(reader.rls().yank_len, 2);
                assert_eq!(reader.rls().last_cmd, Some(ReadlineCmd::BeginningOfLine));
                reader.conf.inputfd = 0;
                reader.colour_suggest_repaint_now();
                reader.conf.inputfd = -1;
                assert!(!reader.force_exec_prompt_and_repaint);
            });
        }

        /// Verifies: REQ-SHELL-280. Technique: state-transition. Oracle: specification.
        ///
        /// `cancel` right after a completion was inserted from the pager
        /// takes the completion back and closes the pager.
        #[test]
        fn cancel_takes_back_the_completion_and_closes_the_pager() {
            with_quiet_reader("ec^", |reader| {
                reader.cycle_command_line = "ec".into();
                reader.cycle_cursor_pos = 2;
                let completion = Completion::new(
                    "ho".into(),
                    WString::new(),
                    StringFuzzyMatch::exact_match(),
                    CompleteFlags::NO_SPACE,
                );
                reader.pager.set_completions(&[completion], true);
                reader.select_completion_in_direction(SelectionMotion::Next, false);
                assert_eq!(with_cursor_marked(reader), "echo^");
                _ = reader.handle_char_event(Some(readline_event(ReadlineCmd::Cancel)));
                assert_eq!(with_cursor_marked(reader), "ec^");
                assert!(reader.pager.is_empty());
            });
        }

        /// Verifies: REQ-SHELL-265. Technique: partition. Oracle: invariant.
        ///
        /// While the pager's search field has the focus, a typed key goes
        /// into the search field, and the command line and the pager stay.
        #[test]
        fn typed_key_goes_to_the_focused_search_field() {
            with_quiet_reader("ec^", |reader| {
                reader.cycle_command_line = "ec".into();
                reader.cycle_cursor_pos = 2;
                let completions = [Completion::from_completion("ho".into())];
                reader.pager.set_completions(&completions, true);
                reader.select_completion_in_direction(SelectionMotion::Next, false);
                reader.pager.set_search_field_shown(true);
                let line = reader.command_line.text().to_owned();
                _ = reader.handle_char_event(Some(CharEvent::from_char('h')));
                assert_eq!(reader.pager.search_field_line.text(), L!("h"));
                assert_eq!(reader.command_line.text(), line);
                assert!(!reader.pager.is_empty());
            });
        }

        /// Verifies: REQ-SHELL-276. Technique: state-transition. Oracle: relation.
        ///
        /// `cancel` during a history search gives back the text the search
        /// began with, and ends the search; another editing command ends it
        /// keeping the line found.
        #[test]
        fn cancel_ends_the_history_search_with_the_text_it_began_with() {
            with_quiet_reader("ec^", |reader| {
                reader.history.clear();
                reader.history.add_commandline("echo hello".into());
                _ = reader.handle_char_event(Some(readline_event(
                    ReadlineCmd::HistoryPrefixSearchBackward,
                )));
                let found = reader.command_line.text().to_owned();
                _ = reader.handle_char_event(Some(readline_event(ReadlineCmd::Cancel)));
                let cancelled = with_cursor_marked(reader);
                let searching = reader.history_search.active();
                _ = reader.handle_char_event(Some(readline_event(
                    ReadlineCmd::HistoryPrefixSearchBackward,
                )));
                _ = reader.handle_char_event(Some(readline_event(ReadlineCmd::EndOfLine)));
                let finished = reader.command_line.text().to_owned();
                let still_searching = reader.history_search.active();
                reader.history.clear();
                assert_eq!(found, L!("echo hello"));
                assert_eq!(cancelled, "ec^");
                assert!(!searching);
                assert_eq!(finished, L!("echo hello"));
                assert!(!still_searching);
            });
        }

        /// Verifies: REQ-SHELL-265. Technique: partition, boundary. Oracle: specification.
        ///
        /// A typed key inserts its text at the cursor; a key from
        /// `self-insert-notfirst` inserts nothing at the line's start, nor
        /// does a control key without text.
        #[test]
        fn typed_key_inserts_its_text_but_not_first_at_the_start() {
            let typed = |before: &str, style: CharInputStyle| {
                with_quiet_reader(before, |reader| {
                    let mut event = CharEvent::from_char('x');
                    event.get_key_mut().unwrap().input_style = style;
                    _ = reader.handle_char_event(Some(event));
                    with_cursor_marked(reader)
                })
            };
            assert_eq!(typed("a^b", CharInputStyle::Normal), "ax^b");
            assert_eq!(typed("^ab", CharInputStyle::Normal), "x^ab");
            assert_eq!(typed("^ab", CharInputStyle::NotFirst), "^ab");
            assert_eq!(typed("a^b", CharInputStyle::NotFirst), "ax^b");
            let control_a = with_quiet_reader("a^b", |reader| {
                let key = crate::input::KeyEvent::from_single_byte(1);
                _ = reader.handle_char_event(Some(CharEvent::from_key(key)));
                with_cursor_marked(reader)
            });
            assert_eq!(control_a, "a^b");
        }

        /// Verifies: REQ-SHELL-393. Technique: partition. Oracle: invariant.
        ///
        /// Focus changes, exit checks, clicks and the terminal's colour and
        /// height changes leave the command line's text as it was, and send
        /// no query where queries are not allowed.
        #[test]
        fn implicit_events_leave_the_line_alone() {
            with_quiet_reader("ab^c", |reader| {
                for event in [
                    ImplicitEvent::CheckExit,
                    ImplicitEvent::FocusIn,
                    ImplicitEvent::FocusOut,
                    ImplicitEvent::MouseLeft(ViewportPosition { x: 0, y: 0 }),
                    ImplicitEvent::NewColourTheme,
                    ImplicitEvent::NewWindowHeight,
                ] {
                    _ = reader.handle_char_event(Some(CharEvent::Implicit(event)));
                    assert_eq!(reader.command_line.text(), L!("abc"));
                    assert!(reader.input_data.blocking_query.is_none());
                }
            });
        }
    }

    mod terminal_answers {
        use super::super::query_capabilities_via_dcs;
        use super::with_quiet_reader;
        use crate::env::Environment as _;
        use crate::input::{
            BackgroundColourQuery, CursorPositionQuery, CursorPositionQueryReason, QueryResponse,
            QueryResultEvent, RecurrentQuery, TerminalQuery,
        };
        use crate::io::IoChain;
        use crate::key::ViewportPosition;
        use crate::prelude::*;
        use crate::terminal::Outputter;
        use crate::tests::prelude::TestEnvironment;

        /// A recurrent query for the cursor position, for `reason`, and the
        /// background colour.
        fn both_queries(reason: CursorPositionQueryReason) -> TerminalQuery {
            TerminalQuery::Recurrent(RecurrentQuery {
                background_colour: Some(BackgroundColourQuery::default()),
                cursor_position: Some(CursorPositionQuery::new(reason)),
            })
        }

        /// Verifies: REQ-SHELL-393. Technique: state-transition. Oracle: specification.
        ///
        /// The terminal's answers fill the query waited for; the answer that
        /// ends them applies the background colour as the colour theme
        /// (white is light) and stops the query; a reply nobody waits for is
        /// ignored.
        #[test]
        fn terminal_answers_fill_the_query_until_it_ends() {
            with_quiet_reader("^", |reader| {
                let white = || crate::input::BackgroundColour::new(0xffff, 0xffff, 0xffff);
                let position = ViewportPosition { x: 0, y: 3 };
                let response = QueryResultEvent::Response;
                _ = reader.handle_char_event(Some(crate::input::CharEvent::QueryResult(response(
                    QueryResponse::PrimaryDeviceAttribute,
                ))));
                assert!(reader.input_data.blocking_query.is_none());
                reader.input_data.blocking_query =
                    Some(both_queries(CursorPositionQueryReason::NewPrompt));
                reader.handle_query_result(response(QueryResponse::BackgroundColour(white())));
                reader.handle_query_result(response(QueryResponse::CursorPosition(position)));
                let answered = Some(TerminalQuery::Recurrent(RecurrentQuery {
                    background_colour: Some(BackgroundColourQuery {
                        result: Some(white()),
                    }),
                    cursor_position: Some(CursorPositionQuery {
                        reason: CursorPositionQueryReason::NewPrompt,
                        result: Some(position),
                    }),
                }));
                assert_eq!(reader.input_data.blocking_query, answered);
                reader.handle_query_result(response(QueryResponse::PrimaryDeviceAttribute));
                assert!(reader.input_data.blocking_query.is_none());
                let theme = reader
                    .parser()
                    .vars()
                    .get(L!("fish_terminal_color_theme"))
                    .map(|variable| variable.as_string());
                assert_eq!(theme, Some(L!("light").to_owned()));
                reader.input_data.blocking_query =
                    Some(both_queries(CursorPositionQueryReason::WindowHeightChange));
                reader.handle_query_result(response(QueryResponse::CursorPosition(position)));
                reader.handle_query_result(QueryResultEvent::Timeout);
                assert!(reader.input_data.blocking_query.is_none());
                reader.input_data.blocking_query =
                    Some(both_queries(CursorPositionQueryReason::NewPrompt));
                reader.handle_query_result(QueryResultEvent::Interrupted);
                assert!(reader.input_data.blocking_query.is_none());
                reader.input_data.blocking_query = Some(TerminalQuery::Recurrent(RecurrentQuery {
                    background_colour: Some(BackgroundColourQuery::default()),
                    cursor_position: None,
                }));
                reader.handle_query_result(response(QueryResponse::CursorPosition(position)));
                reader.handle_query_result(response(QueryResponse::PrimaryDeviceAttribute));
                assert!(reader.input_data.blocking_query.is_none());
                reader.with_parser(|parser| {
                    parser.eval(L!("set -e -g fish_terminal_color_theme"), &IoChain::new())
                });
            });
        }

        /// Verifies: REQ-SHELL-393. Technique: partition. Oracle: specification.
        ///
        /// The capability queries are sent as `XTGETTCAP` device control
        /// strings inside the alternate screen, and not at all under GNU
        /// `screen`.
        #[test]
        fn capability_queries_are_not_sent_under_gnu_screen() {
            let written = |pairs: &[(&str, &str)]| {
                let mut environment = TestEnvironment::new();
                for (name, value) in pairs {
                    environment
                        .vars
                        .insert(WString::from_str(name), WString::from_str(value));
                }
                let mut out = Outputter::new_buffering();
                query_capabilities_via_dcs(&mut out, &environment);
                String::from_utf8_lossy(out.contents()).into_owned()
            };
            assert_eq!(written(&[("STY", "1.pts")]), "");
            assert_eq!(written(&[("TERM", "screen")]), "");
            assert_eq!(written(&[("TERM", "screen-256color")]), "");
            let sent = written(&[("TERM", "xterm-256color")]);
            assert!(sent.starts_with("\x1b[?1049h"));
            assert_eq!(sent.matches("\x1bP+q").count(), 2);
            assert!(sent.ends_with("\x1b[?1049l"));
        }
    }

    mod orphan_check {
        use nix::unistd::{Pid, getpgrp};

        use super::super::check_for_orphaned_process;

        /// Verifies: REQ-SHELL-393. Technique: boundary. Oracle: invariant.
        ///
        /// A shell whose process group lives is not orphaned on the checks
        /// that only signal it, is taken as orphaned after 4096 tries, and
        /// is orphaned when its process group's leader is gone.
        #[test]
        fn shell_is_orphaned_when_its_group_leader_is_gone() {
            let own_group = getpgrp();
            assert!(!check_for_orphaned_process(1, own_group));
            assert!(!check_for_orphaned_process(64, own_group));
            assert!(check_for_orphaned_process(4097, own_group));
            assert!(check_for_orphaned_process(0, Pid::from_raw(i32::MAX)));
        }
    }

    mod exit_warning {
        use nix::sys::signal::{Signal, kill};

        use super::super::super::tests::with_reader;
        use super::super::check_exit_loop_maybe_warning;
        use crate::input::InputEventQueuer as _;
        use crate::io::IoChain;
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-287. Technique: state-transition. Oracle: specification.
        ///
        /// A request to exit while a job runs in the background warns once
        /// and does not exit; the second request in a row exits.
        #[test]
        fn exit_with_a_background_job_warns_once_then_exits() {
            with_reader("^", |reader| {
                reader.with_parser(|parser| parser.eval(L!("/bin/sleep 30 &"), &IoChain::new()));
                let pids: Vec<_> = reader
                    .parser()
                    .jobs()
                    .iter()
                    .flat_map(|job| job.external_procs().filter_map(crate::proc::Process::pid))
                    .collect();
                reader.exit_loop_requested = true;
                reader.force_exec_prompt_and_repaint = false;
                let first = check_exit_loop_maybe_warning(Some(&mut *reader));
                let after_first = (
                    reader.exit_loop_requested,
                    reader.did_warn_for_bg_jobs,
                    reader.force_exec_prompt_and_repaint,
                );
                reader.exit_loop_requested = true;
                let second = check_exit_loop_maybe_warning(Some(&mut *reader));
                // The child is waited for but not reaped, so that its number
                // stays this test's child until the reader's own reaping takes
                // it: a child reaped here would leave that reaping's waitpid
                // an error (ECHILD), which it takes for no number at all.
                for pid in &pids {
                    let pid = nix::unistd::Pid::from_raw(pid.get());
                    _ = kill(pid, Signal::SIGKILL);
                    _ = nix::sys::wait::waitid(
                        nix::sys::wait::Id::Pid(pid),
                        nix::sys::wait::WaitPidFlag::WEXITED | nix::sys::wait::WaitPidFlag::WNOWAIT,
                    );
                }
                reader.prepare_to_select();
                reader.select_interrupted();
                assert_eq!(pids.len(), 1);
                assert!(!first);
                // The warning repaints the prompt below it.
                assert_eq!(after_first, (false, true, true));
                assert!(second);
            });
        }
    }

    mod bindings {
        use std::sync::mpsc::channel;
        use std::thread::spawn;

        use nix::sys::termios::{SetArg, cfmakeraw, tcgetattr, tcsetattr};
        use nix::unistd::{ttyname, write};

        use super::super::super::terminal_modes::term_fix_shell_modes;
        use super::super::super::tests::{pseudo_terminal, with_cursor_marked, with_reader};
        use super::super::super::{Refusal, current_reader_data, reader_data_stack};
        use super::with_quiet_reader;
        use crate::common::shell_modes;
        use crate::env::EnvMode;
        use crate::env::Environment as _;
        use crate::env_dispatch::{
            VarChangeMilieu, env_dispatch_var_change, handle_fish_cursor_selection_mode_change,
        };
        use crate::input::init_input;
        use crate::io::IoChain;
        use crate::parser::ParserEnvSetMode;
        use crate::prelude::*;
        use crate::reader::{
            CursorSelectionMode, reader_exit_signal, signal_safe_reader_set_exit_signal,
        };
        use crate::timeout::Timeout;

        /// Verifies: REQ-SHELL-396. Technique: partition. Oracle: invariant.
        ///
        /// A binding's command runs, but leaves `$status` as it was.
        #[test]
        fn binding_command_keeps_the_last_status() {
            with_reader("^", |reader| {
                reader.with_parser(|parser| parser.eval(L!("false"), &IoChain::new()));
                assert_eq!(reader.parser().last_status(), 1);
                reader.eval_bind_cmd(L!("set -g aosh_bound_ran yes; true"));
                assert_eq!(reader.parser().last_status(), 1);
                let ran = reader.parser().vars().get(L!("aosh_bound_ran"));
                assert!(ran.is_some());
                reader.with_parser(|parser| {
                    parser.eval(L!("set -e -g aosh_bound_ran"), &IoChain::new())
                });
            });
        }

        /// Verifies: REQ-SHELL-394, REQ-SHELL-469. Technique: scenario. Oracle: specification
        /// (`doc_src/cmds/commandline.rst`).
        ///
        /// `commandline` in a binding's command acts on the line the reader
        /// reads: it prints it, inserts at the cursor (`-i`), replaces it
        /// (`-r`), moves the cursor (`-C`) and runs a readline command (`-f`).
        #[test]
        fn commandline_in_a_binding_acts_on_the_reading_line() {
            with_reader("ab^c", |reader| {
                // A binding runs in an interactive Shell; `commandline` refuses outside one.
                reader.with_parser(|parser| parser.interactive_initialised = true);
                reader.eval_bind_cmd(L!("set -g aosh_seen (commandline); commandline -i X"));
                assert_eq!(with_cursor_marked(reader), "abX^c");
                let seen = reader
                    .parser()
                    .vars()
                    .get(L!("aosh_seen"))
                    .map(|variable| variable.as_string());
                assert_eq!(seen, Some(L!("abc").to_owned()));
                reader.eval_bind_cmd(L!("commandline -r 'hello world'; commandline -C 5"));
                assert_eq!(with_cursor_marked(reader), "hello^ world");
                reader.eval_bind_cmd(L!("commandline -f end-of-line"));
                assert_eq!(with_cursor_marked(reader), "hello world^");
                reader
                    .with_parser(|parser| parser.eval(L!("set -e -g aosh_seen"), &IoChain::new()));
            });
        }

        /// Verifies: REQ-SHELL-469. Technique: scenario. Oracle: specification
        /// (fish 4.10.0's `doc_src/interactive.rst`, the variables the line editor reads).
        ///
        /// The handlers of the variables the line editor watches, run while the
        /// reader is lent as a binding's `set` runs them, act on the reader that
        /// reads: the cursor's selection mode follows its variable, and a colour
        /// asks for a repaint.
        #[test]
        fn a_variable_handler_run_lent_acts_on_the_reading_reader() {
            with_reader("^", |reader| {
                reader.force_exec_prompt_and_repaint = false;
                reader.with_parser(|parser| {
                    _ = parser.set_one(
                        L!("fish_cursor_selection_mode"),
                        ParserEnvSetMode::new(EnvMode::GLOBAL),
                        L!("inclusive").to_owned(),
                    );
                    handle_fish_cursor_selection_mode_change(parser.vars());
                    let milieu = VarChangeMilieu {
                        is_repainting: false,
                        global_or_universal: true,
                    };
                    env_dispatch_var_change(milieu, L!("fish_color_normal"), parser.vars());
                });
                assert_eq!(reader.cursor_selection_mode, CursorSelectionMode::Inclusive);
                assert!(reader.force_exec_prompt_and_repaint);
                reader.with_parser(|parser| {
                    _ = parser.remove_var(
                        L!("fish_cursor_selection_mode"),
                        ParserEnvSetMode::new(EnvMode::GLOBAL),
                    );
                });
            });
        }

        /// Verifies: REQ-SHELL-394, REQ-SHELL-469. Technique: scenario. Oracle: specification
        /// (`doc_src/cmds/read.rst`).
        ///
        /// `read` run by a binding's command, its input a terminal where the
        /// keys wait: it reads with a reader of its own, which starts from the
        /// line `--command` gives and ends at enter, so that the variable holds
        /// that line with the key typed; `read`'s reader is popped, and the
        /// binding's is left as it was, held by its holder again. The
        /// terminal's other end is closed once `Timeout::Answer` has passed,
        /// ending a reading that waits for more.
        #[test]
        fn read_in_a_binding_reads_a_reader_of_its_own() {
            with_quiet_reader("ab^c", |reader| {
                let (controller, side) = pseudo_terminal();
                let mut raw = tcgetattr(&side).expect("the terminal's modes");
                cfmakeraw(&mut raw);
                tcsetattr(&side, SetArg::TCSANOW, &raw).expect("the terminal is raw");
                // The keys arrive while the terminal is raw, so that enter
                // stays a carriage return, whatever the Shell's modes do later.
                let typed = write(&controller, b"x\r").expect("the keys are typed");
                assert_eq!(typed, 2);
                let path = ttyname(&side).expect("the terminal has a name");
                let (done, finished) = channel::<()>();
                let watcher = spawn(move || {
                    let late = finished.recv_timeout(Timeout::Answer.duration()).is_err();
                    drop(controller);
                    late
                });
                // The Shell's start: its own modes for the terminal, an
                // interactive parser, and the preset bindings, by which enter
                // executes the line.
                let mut modes = raw.clone();
                term_fix_shell_modes(&mut modes);
                let former_shell_modes = std::mem::replace(&mut *shell_modes(), modes);
                reader.with_parser(|parser| parser.interactive_initialised = true);
                init_input();
                reader.eval_bind_cmd(&WString::from_str(&format!(
                    "read -g --command preset aosh_read <{}",
                    path.display()
                )));
                *shell_modes() = former_shell_modes;
                _ = done.send(());
                let late = watcher.join().expect("the watcher ends");
                let exit_signal = reader_exit_signal();
                signal_safe_reader_set_exit_signal(0);
                assert!(!late, "read did not end within its bound");
                assert_eq!(exit_signal, 0);
                let read = reader
                    .parser()
                    .vars()
                    .get(L!("aosh_read"))
                    .map(|variable| variable.as_string());
                assert_eq!(read, Some(L!("presetx").to_owned()));
                assert_eq!(with_cursor_marked(reader), "ab^c");
                // `read`'s reader is gone, and the binding's is its holder's again.
                assert_eq!(reader_data_stack().len(), 1);
                assert_eq!(current_reader_data().err(), Some(Refusal::InUse));
                reader.with_parser(|parser| {
                    parser.eval(L!("set -e -g aosh_read"), &IoChain::new());
                });
            });
        }
    }
}
