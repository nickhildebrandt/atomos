// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/reader/reader.rs`; the readline command dispatch
//! split from the reader, its long match split into a function per group of
//! commands, without `unwrap`, and tested.
//!
//! The readline commands, each bound to a key by `bind` (fish's
//! `doc_src/cmds/bind.rst`), applied to the reader's state: the dispatch, and
//! the commands of the history, the pager, the completion and the screen. The
//! commands that edit the text are in `editing.rs`.

use std::borrow::Cow;

use super::history_search::SearchMode;
use super::{
    CompletionAction, CursorEndMode, EditableLineTag, Reader, ReaderData,
    autosuggestion::AutosuggestionPortion, history_pager::HistoryPagerInvocation,
    rendering::reader_save_screen_state,
};
use crate::{
    builtins::STATUS_CMD_ERROR,
    editable_line::{Edit, line_at_cursor},
    env::Statuses,
    event,
    highlight::parse_text_face_for_highlight,
    history::SearchDirection,
    input::ReadlineCmd,
    pager::SelectionMotion,
    parse_util::{
        SPACES_PER_INDENT, compute_indents, escape_wildcards, get_cmdsubst_extent,
        get_line_from_offset, get_offset, get_offset_from_line, get_token_extent, lineno,
    },
    prelude::*,
    terminal::{Outputter, TerminalCommand::ClearScreen},
    termsize::termsize_last,
    text_face::TextFace,
    tty_handoff::TtyHandoff,
};

impl Reader<'_> {
    /// Returns the length of the command line in characters, a short cover the reader's
    /// commands use to name the end of the command line.
    pub(super) fn command_line_len(&self) -> usize {
        self.command_line.len()
    }

    /// Moves the cursor of the line the tag names to `new_pos`, or with `None` only re-applies
    /// the cursor end mode and the selection, by `ReaderData::update_buff_pos`, so that the
    /// reader's commands need not reach through to the reader's data. Returns `false` when the
    /// cursor end mode left the cursor where it was.
    pub(super) fn update_buff_pos(&mut self, elt: EditableLineTag, new_pos: Option<usize>) -> bool {
        ReaderData::update_buff_pos(self, elt, new_pos)
    }

    /// Applies the edit to the line the tag names as an undo step of its own, by
    /// `ReaderData::push_edit`, so that the reader's commands need not reach through to the
    /// reader's data.
    pub(super) fn push_edit(&mut self, elt: EditableLineTag, edit: Edit) {
        ReaderData::push_edit(self, elt, edit);
    }

    /// Applies one readline command, as `bind` binds it to a key or `commandline -f` names it,
    /// to the reader's state: this is where every key that does not insert text takes effect.
    ///
    /// The commands that move the cursor, search and navigate the history, drive the pager and
    /// complete are handled here; every other command goes on to `handle_editing_command`.
    pub(super) fn handle_readline_command(&mut self, command: ReadlineCmd) {
        match command {
            ReadlineCmd::BeginningOfLine
            | ReadlineCmd::EndOfLine
            | ReadlineCmd::BeginningOfBuffer
            | ReadlineCmd::EndOfBuffer => self.move_to_line_or_buffer_edge(command),
            ReadlineCmd::Complete
            | ReadlineCmd::CompleteAndSearch
            | ReadlineCmd::PagerToggleSearch => self.complete_or_toggle_pager_search(command),
            ReadlineCmd::HistoryPrefixSearchBackward
            | ReadlineCmd::HistoryPrefixSearchForward
            | ReadlineCmd::HistorySearchBackward
            | ReadlineCmd::HistorySearchForward
            | ReadlineCmd::HistoryTokenSearchBackward
            | ReadlineCmd::HistoryTokenSearchForward
            | ReadlineCmd::HistoryLastTokenSearchBackward
            | ReadlineCmd::HistoryLastTokenSearchForward => self.search_history(command),
            ReadlineCmd::HistoryPager => self.open_or_advance_history_pager(),
            ReadlineCmd::HistoryDelete | ReadlineCmd::HistoryPagerDelete => {
                self.delete_history_entry();
            }
            ReadlineCmd::BackwardChar
            | ReadlineCmd::BackwardCharPassive
            | ReadlineCmd::ForwardChar
            | ReadlineCmd::ForwardSingleChar
            | ReadlineCmd::ForwardCharPassive => self.move_by_char(command),
            ReadlineCmd::ForwardWordEmacs
            | ReadlineCmd::ForwardBigwordEmacs
            | ReadlineCmd::KillWordEmacs
            | ReadlineCmd::KillBigwordEmacs
            | ReadlineCmd::NextdOrForwardWordEmacs => self.forward_word_or_kill_word(command),
            ReadlineCmd::BackwardKillToken
            | ReadlineCmd::BackwardToken
            | ReadlineCmd::KillToken
            | ReadlineCmd::ForwardToken => self.move_or_kill_by_token(command),
            ReadlineCmd::BackwardWord
            | ReadlineCmd::BackwardWordEnd
            | ReadlineCmd::BackwardPathComponent
            | ReadlineCmd::BackwardBigword
            | ReadlineCmd::BackwardBigwordEnd
            | ReadlineCmd::PrevdOrBackwardWord
            | ReadlineCmd::ForwardWordVi
            | ReadlineCmd::ForwardBigwordVi
            | ReadlineCmd::ForwardWordEnd
            | ReadlineCmd::ForwardBigwordEnd
            | ReadlineCmd::ForwardPathComponent => self.move_by_word(command),
            ReadlineCmd::BeginningOfHistory
            | ReadlineCmd::EndOfHistory
            | ReadlineCmd::UpLine
            | ReadlineCmd::DownLine => self.move_up_or_down(command),
            ReadlineCmd::ForwardJump
            | ReadlineCmd::BackwardJump
            | ReadlineCmd::ForwardJumpTill
            | ReadlineCmd::BackwardJumpTill
            | ReadlineCmd::RepeatJump
            | ReadlineCmd::ReverseRepeatJump => self.jump_to_character(command),
            ReadlineCmd::JumpToMatchingBracket | ReadlineCmd::JumpTillMatchingBracket => {
                self.jump_to_or_till_matching_bracket(command);
            }
            _ => self.handle_editing_command(command),
        }
    }

    /// Applies the readline commands `handle_readline_command` hands on: those that kill, yank,
    /// delete, change case, transpose, select, undo and insert lines, those of the
    /// autosuggestion and abbreviations, and those that cancel, execute, exit and repaint.
    #[expect(
        clippy::too_many_lines,
        reason = "one exhaustive match over every command, so that a new one fails to compile until it is placed"
    )]
    fn handle_editing_command(&mut self, command: ReadlineCmd) {
        match command {
            ReadlineCmd::CancelCommandline
            | ReadlineCmd::ClearCommandline
            | ReadlineCmd::Cancel => self.cancel_or_clear_command_line(command),
            ReadlineCmd::RepaintMode
            | ReadlineCmd::ForceRepaint
            | ReadlineCmd::Repaint
            | ReadlineCmd::Execute
            | ReadlineCmd::ClearScreenAndRepaint
            | ReadlineCmd::ScrollbackPush => self.repaint_or_execute(command),
            ReadlineCmd::KillLine | ReadlineCmd::BackwardKillLine => {
                self.kill_to_line_edge(command);
            }
            ReadlineCmd::KillWholeLine | ReadlineCmd::KillInnerLine => {
                self.kill_whole_or_inner_line(command);
            }
            ReadlineCmd::Yank | ReadlineCmd::YankPop => self.yank_or_rotate(command),
            ReadlineCmd::BackwardDeleteChar
            | ReadlineCmd::Exit
            | ReadlineCmd::DeleteOrExit
            | ReadlineCmd::DeleteChar => self.delete_char_or_exit(command),
            ReadlineCmd::BackwardKillWord
            | ReadlineCmd::BackwardKillPathComponent
            | ReadlineCmd::BackwardKillBigword
            | ReadlineCmd::KillWordVi
            | ReadlineCmd::KillBigwordVi
            | ReadlineCmd::KillPathComponent
            | ReadlineCmd::KillInnerWord
            | ReadlineCmd::KillInnerBigWord
            | ReadlineCmd::KillAWord
            | ReadlineCmd::KillABigWord => self.kill_word_or_path_component(command),
            ReadlineCmd::SuppressAutosuggestion
            | ReadlineCmd::AcceptAutosuggestion
            | ReadlineCmd::ExpandAbbr => self.handle_autosuggestion_or_abbreviation(command),
            ReadlineCmd::TransposeChars | ReadlineCmd::TransposeWords => {
                self.transpose_chars_or_words(command);
            }
            ReadlineCmd::TogglecaseChar | ReadlineCmd::TogglecaseSelection => {
                self.toggle_case(command);
            }
            ReadlineCmd::UpcaseSelection | ReadlineCmd::DowncaseSelection => {
                self.change_case_of_selection(command);
            }
            ReadlineCmd::UpcaseWord | ReadlineCmd::DowncaseWord | ReadlineCmd::CapitaliseWord => {
                self.change_case_of_word(command);
            }
            ReadlineCmd::BeginSelection
            | ReadlineCmd::EndSelection
            | ReadlineCmd::SwapSelectionStartStop
            | ReadlineCmd::KillSelection => self.edit_selection(command),
            ReadlineCmd::InsertLineOver | ReadlineCmd::InsertLineUnder => {
                self.insert_line_over_or_under(command);
            }
            ReadlineCmd::Undo
            | ReadlineCmd::Redo
            | ReadlineCmd::BeginUndoGroup
            | ReadlineCmd::EndUndoGroup => self.undo_redo_or_group(command),
            ReadlineCmd::SelfInsert
            | ReadlineCmd::SelfInsertNotFirst
            | ReadlineCmd::GetKey
            | ReadlineCmd::FuncAnd
            | ReadlineCmd::FuncOr => {
                // This can be reached via `commandline -f and` etc
                // panic!("should have been handled by inputter_t::readch");
            }
            // The commands `handle_readline_command` handles itself, listed so that the match
            // is exhaustive and a new command fails to compile until it is placed.
            ReadlineCmd::BackwardBigword
            | ReadlineCmd::BackwardBigwordEnd
            | ReadlineCmd::BackwardChar
            | ReadlineCmd::BackwardCharPassive
            | ReadlineCmd::BackwardJump
            | ReadlineCmd::BackwardJumpTill
            | ReadlineCmd::BackwardKillToken
            | ReadlineCmd::BackwardPathComponent
            | ReadlineCmd::BackwardToken
            | ReadlineCmd::BackwardWord
            | ReadlineCmd::BackwardWordEnd
            | ReadlineCmd::BeginningOfBuffer
            | ReadlineCmd::BeginningOfHistory
            | ReadlineCmd::BeginningOfLine
            | ReadlineCmd::Complete
            | ReadlineCmd::CompleteAndSearch
            | ReadlineCmd::DownLine
            | ReadlineCmd::EndOfBuffer
            | ReadlineCmd::EndOfHistory
            | ReadlineCmd::EndOfLine
            | ReadlineCmd::ForwardBigwordEmacs
            | ReadlineCmd::ForwardBigwordEnd
            | ReadlineCmd::ForwardBigwordVi
            | ReadlineCmd::ForwardChar
            | ReadlineCmd::ForwardCharPassive
            | ReadlineCmd::ForwardJump
            | ReadlineCmd::ForwardJumpTill
            | ReadlineCmd::ForwardPathComponent
            | ReadlineCmd::ForwardSingleChar
            | ReadlineCmd::ForwardToken
            | ReadlineCmd::ForwardWordEmacs
            | ReadlineCmd::ForwardWordEnd
            | ReadlineCmd::ForwardWordVi
            | ReadlineCmd::HistoryDelete
            | ReadlineCmd::HistoryLastTokenSearchBackward
            | ReadlineCmd::HistoryLastTokenSearchForward
            | ReadlineCmd::HistoryPager
            | ReadlineCmd::HistoryPagerDelete
            | ReadlineCmd::HistoryPrefixSearchBackward
            | ReadlineCmd::HistoryPrefixSearchForward
            | ReadlineCmd::HistorySearchBackward
            | ReadlineCmd::HistorySearchForward
            | ReadlineCmd::HistoryTokenSearchBackward
            | ReadlineCmd::HistoryTokenSearchForward
            | ReadlineCmd::JumpTillMatchingBracket
            | ReadlineCmd::JumpToMatchingBracket
            | ReadlineCmd::KillBigwordEmacs
            | ReadlineCmd::KillToken
            | ReadlineCmd::KillWordEmacs
            | ReadlineCmd::NextdOrForwardWordEmacs
            | ReadlineCmd::PagerToggleSearch
            | ReadlineCmd::PrevdOrBackwardWord
            | ReadlineCmd::RepeatJump
            | ReadlineCmd::ReverseRepeatJump
            | ReadlineCmd::UpLine => unreachable!(
                "handle_readline_command handles the motion, history, pager and completion \
                 commands itself, and hands only the others on"
            ),
        }
    }

    /// Handles `beginning-of-line`, `end-of-line`, `beginning-of-buffer` and `end-of-buffer`:
    /// moves the cursor to the start or end of its line or of the whole command line, and at
    /// the autosuggestion, the two end commands accept it.
    fn move_to_line_or_buffer_edge(&mut self, command: ReadlineCmd) {
        match command {
            ReadlineCmd::BeginningOfLine => {
                // Go to beginning of line.
                loop {
                    let (elt, el) = self.active_edit_line();
                    let position = {
                        let position = el.position();
                        if position == 0 || el.text().char_at(position - 1) == '\n' {
                            break;
                        }
                        position
                    };
                    self.update_buff_pos(elt, Some(position - 1));
                }
            }
            ReadlineCmd::EndOfLine => {
                if self.is_at_autosuggestion() {
                    self.accept_autosuggestion(AutosuggestionPortion::Line);
                } else if !self.is_at_end() {
                    loop {
                        let position = {
                            let (_elt, el) = self.active_edit_line();
                            let position = el.position();
                            if position == el.len() {
                                break;
                            }
                            if el.text().char_at(position) == '\n' {
                                break;
                            }
                            position
                        };
                        if !self.update_buff_pos(self.active_edit_line_tag(), Some(position + 1)) {
                            break;
                        }
                    }
                }
            }
            ReadlineCmd::BeginningOfBuffer => {
                self.update_buff_pos(EditableLineTag::Commandline, Some(0));
            }
            ReadlineCmd::EndOfBuffer => {
                if self.is_at_autosuggestion() {
                    self.accept_autosuggestion(AutosuggestionPortion::Count(usize::MAX));
                } else {
                    self.update_buff_pos(
                        EditableLineTag::Commandline,
                        Some(self.command_line_len()),
                    );
                }
            }
            _ => unreachable!(
                "handle_readline_command passes only the line and buffer edge commands here"
            ),
        }
    }

    /// Handles `cancel-commandline`, `clear-commandline` and `cancel`. The first two empty the
    /// command line, or end the reader where it exits on an interrupt; `cancel-commandline`
    /// also prints `^C` after the abandoned line and leaves it on the screen. `cancel` undoes a
    /// completion that was inserted just before.
    fn cancel_or_clear_command_line(&mut self, command: ReadlineCmd) {
        match command {
            ReadlineCmd::CancelCommandline | ReadlineCmd::ClearCommandline => {
                if self.conf.exit_on_interrupt {
                    self.parser()
                        .set_last_statuses(Statuses::just(STATUS_CMD_ERROR));
                    self.exit_loop_requested = true;
                    return;
                }
                if self.command_line.is_empty() {
                    return;
                }
                if command == ReadlineCmd::CancelCommandline {
                    // Move cursor to the end of the line.
                    let end = self.command_line.len();
                    {
                        let tmp =
                            std::mem::replace(&mut self.cursor_end_mode, CursorEndMode::Exclusive);
                        self.update_buff_pos(EditableLineTag::Commandline, Some(end));
                        self.cursor_end_mode = tmp;
                    }

                    self.autosuggestion.clear();
                    // Repaint also changes the actual cursor position
                    if self.is_repaint_needed(None) {
                        self.layout_and_repaint(L!("cancel"));
                    }

                    let mut outp = Outputter::stdoutput().borrow_mut();
                    if let Some(cancel_face) = self.vars().get(L!("fish_color_cancel")) {
                        outp.set_text_face(
                            parse_text_face_for_highlight(&cancel_face)
                                .unwrap_or(TextFace::terminal_default()),
                        );
                    }
                    outp.write_wstr(L!("^C"));
                    outp.reset_text_face();

                    // We print a newline last so the prompt_sp hack doesn't get us.
                    outp.push(b'\n');
                }
                self.push_edit(
                    EditableLineTag::Commandline,
                    Edit::new(0..self.command_line_len(), L!("").to_owned()),
                );
                if command == ReadlineCmd::CancelCommandline {
                    self.screen
                        .reset_abandoning_line(Some(termsize_last().width()));
                }

                // Post fish_cancel.
                self.with_parser(|parser| {
                    event::fire_generic(parser, L!("fish_cancel").to_owned(), vec![]);
                });
            }
            ReadlineCmd::Cancel => {
                // If we last inserted a completion, undo it.
                // This doesn't apply if the completion was selected via the pager
                // (in which case the last command is "execute" or similar,
                // but never complete{,_and_search})
                //
                // Also paging is already cancelled above.
                if self.rls().completion_action == Some(CompletionAction::InsertedUnique)
                    && matches!(
                        self.rls().last_cmd,
                        Some(ReadlineCmd::Complete | ReadlineCmd::CompleteAndSearch)
                    )
                {
                    let (elt, _el) = self.active_edit_line();
                    self.undo(elt);
                    self.update_buff_pos(elt, None);
                }
            }
            _ => unreachable!(
                "handle_editing_command passes only the cancel and clear commands here"
            ),
        }
    }

    /// Handles `repaint-mode`, `force-repaint`, `repaint`, `execute`, `clear-screen` and
    /// `scrollback-push`: runs the prompt again and redraws it with the command line (only the
    /// mode prompt for `repaint-mode`, where there is one), executes the command line, clears
    /// the screen before the redraw, or pushes the screen's contents into the scrollback.
    fn repaint_or_execute(&mut self, command: ReadlineCmd) {
        match command {
            ReadlineCmd::RepaintMode | ReadlineCmd::ForceRepaint | ReadlineCmd::Repaint => {
                self.queued_repaint = false;
                self.with_parser(|parser| parser.libdata_mut().is_repaint = true);
                if command == ReadlineCmd::RepaintMode {
                    // Repaint the mode-prompt only if possible.
                    // This is an optimisation basically exclusively for vi-mode, since the prompt
                    // may sometimes take a while but when switching the mode all we care about is
                    // the mode-prompt.
                    //
                    // Because some users set `fish_mode_prompt` to an empty function and display
                    // the mode elsewhere, we detect if the mode output is empty.

                    // Don't go into an infinite loop of repainting.
                    // This can happen e.g. if a variable triggers a repaint,
                    // and the variable is set inside the prompt (fish-shell issue 7324).
                    // builtin commandline will refuse to enqueue these.
                    self.exec_prompt(false, false);
                    if !self.mode_prompt_buff.is_empty() {
                        if self.is_repaint_needed(None) {
                            self.screen.reset_line(/*repaint_prompt=*/ true);
                            self.layout_and_repaint(L!("mode"));
                        }
                        self.with_parser(|parser| parser.libdata_mut().is_repaint = false);
                        return;
                    }
                    // Else we repaint as normal.
                }
                self.exec_prompt(true, false);
                self.screen.reset_line(/*repaint_prompt=*/ true);
                self.layout_and_repaint(L!("readline"));
                self.force_exec_prompt_and_repaint = false;
                self.with_parser(|parser| parser.libdata_mut().is_repaint = false);
            }
            ReadlineCmd::Execute => {
                if !self.handle_execute() {
                    let line = self.command_line.text().to_owned();
                    self.with_parser(|parser| {
                        event::fire_generic(parser, L!("fish_posterror").to_owned(), vec![line]);
                    });
                    self.screen
                        .reset_abandoning_line(Some(termsize_last().width()));
                }
            }
            ReadlineCmd::ClearScreenAndRepaint => {
                self.clear_screen_and_repaint();
            }
            ReadlineCmd::ScrollbackPush => {
                self.screen.push_to_scrollback();
            }
            _ => unreachable!(
                "handle_editing_command passes only the repaint and execute commands here"
            ),
        }
    }

    /// Handles `complete`, `complete-and-search` and `pager-toggle-search`: completes at the
    /// cursor, or, pressed again, discloses the whole pager and then cycles through its
    /// completions; `pager-toggle-search` shows or hides the pager's search field, and advances
    /// the history pager where it is open.
    fn complete_or_toggle_pager_search(&mut self, command: ReadlineCmd) {
        match command {
            ReadlineCmd::Complete | ReadlineCmd::CompleteAndSearch => {
                if !self.conf.complete_ok {
                    return;
                }
                if self.is_navigating_pager_contents()
                    || (self.rls().completion_action == Some(CompletionAction::ShownAmbiguous)
                        && self.rls().last_cmd == Some(ReadlineCmd::Complete))
                {
                    // The user typed complete more than once in a row. If we are not yet fully
                    // disclosed, then become so; otherwise cycle through our available completions.
                    if self.current_page_rendering.remaining_to_disclose != 0 {
                        self.pager.set_fully_disclosed();
                    } else {
                        self.select_completion_in_direction(
                            if command == ReadlineCmd::Complete {
                                SelectionMotion::Next
                            } else {
                                SelectionMotion::Prev
                            },
                            false,
                        );
                    }
                } else {
                    // Either the user hit tab only once, or we had no visible completion list.
                    // Disable tty protocols while we compute completions, so that control-C
                    // triggers SIGINT (suppressed by CSI-U).
                    // The handoff tells the reader it wrote, through the stack.
                    let mut tty = TtyHandoff::new(reader_save_screen_state);
                    self.lend(|| tty.disable_tty_protocols());
                    self.compute_and_apply_completions(command);
                    self.lend(move || drop(tty));
                }
            }
            ReadlineCmd::PagerToggleSearch => {
                if let Some(history_pager) = &self.history_pager {
                    if history_pager.start == 0 {
                        self.flash(0..self.command_line.len());
                        return;
                    }
                    self.fill_history_pager(
                        HistoryPagerInvocation::Advance,
                        Some(SelectionMotion::Next),
                        SearchDirection::Forward,
                    );
                    return;
                }
                if !self.pager.is_empty() {
                    // Toggle search, and begin navigating if we are now searching.
                    let sfs = self.pager.is_search_field_shown();
                    self.pager.set_search_field_shown(!sfs);
                    self.pager.set_fully_disclosed();
                    if self.pager.is_search_field_shown() && !self.is_navigating_pager_contents() {
                        self.select_completion_in_direction(SelectionMotion::South, false);
                    }
                }
            }
            _ => unreachable!(
                "handle_readline_command passes only the completion and pager commands here"
            ),
        }
    }

    /// Handles the history searches `history-search-backward`, `history-search-forward`,
    /// `history-prefix-search-backward`, `history-prefix-search-forward`,
    /// `history-token-search-backward`, `history-token-search-forward`,
    /// `history-last-token-search-backward` and `history-last-token-search-forward`: starts a
    /// search of the command's kind from the command line where none of that kind runs, moves
    /// it one match in the command's direction, and flashes where there is no match.
    fn search_history(&mut self, command: ReadlineCmd) {
        let mode = history_search_mode(command);

        let was_active_before = self.history_search.active();

        if self.history_search.is_at_present() && mode != self.history_search.mode() {
            let data: &mut ReaderData = self;
            let el = &data.command_line;
            if matches!(mode, SearchMode::Token | SearchMode::LastToken) {
                // Searching by token.
                let (token_range, _) = get_token_extent(el.text(), el.position());
                data.history_search.reset_to_mode(
                    el.text()[token_range.clone()].to_owned(),
                    data.history.clone(),
                    mode,
                    token_range.start,
                );
            } else {
                // Searching by line.
                data.history_search.reset_to_mode(
                    el.text().to_owned(),
                    data.history.clone(),
                    mode,
                    0,
                );

                // Skip the autosuggestion in the history unless it was truncated.
                let suggest = &data.autosuggestion.text;
                if !suggest.is_empty()
                    && !data.screen.autosuggestion_is_truncated
                    && mode != SearchMode::Prefix
                {
                    data.history_search.add_skip(suggest.clone());
                }
            }
        }
        assert!(self.history_search.active());
        let direction = history_search_direction(command);
        let found = self.history_search.move_in_direction(direction);

        // Signal that we've found nothing
        if !found {
            let result_range = self.history_search.search_result_range();
            self.flash(if result_range.is_empty() {
                0..self.command_line.len()
            } else {
                result_range
            });
        }

        if found {
            self.update_command_line_from_history_search();
        } else if !was_active_before {
            self.history_search.reset();
        }
    }

    /// Handles `history-pager`: opens the history pager on the command line's text (or the
    /// running history search's term), or, where it is open, shows the next older page.
    fn open_or_advance_history_pager(&mut self) {
        if let Some(history_pager) = &self.history_pager {
            if history_pager.end > self.history.size() {
                self.flash(0..self.command_line.len());
                return;
            }
            self.fill_history_pager(
                HistoryPagerInvocation::Advance,
                Some(SelectionMotion::Next),
                SearchDirection::Backward,
            );
            return;
        }

        // Record our cycle_command_line.
        self.cycle_command_line = self.command_line.text().to_owned();
        self.cycle_cursor_pos = self.command_line.position();

        self.history_pager = Some(0..1);
        // Update the pager data.
        self.pager.set_search_field_shown(true);
        // U+25BA BLACK RIGHT-POINTING POINTER marks the history pager's search field.
        self.pager.set_prefix(Cow::Borrowed(L!("\u{25BA} ")), false);
        // Update the search field, which triggers the actual history search.
        let search_string =
            if !self.history_search.active() || self.history_search.search_string().is_empty() {
                let cmdsub =
                    get_cmdsubst_extent(self.command_line.text(), self.command_line.position());
                let cmdsub = &self.command_line.text()[cmdsub];
                let needle = if cmdsub.contains('\n') {
                    line_at_cursor(self.command_line.text(), self.command_line.position())
                } else {
                    cmdsub
                };
                escape_wildcards(needle)
            } else {
                // If we have an actual history search already going, reuse that term
                // - this is if the user looks around a bit and decides to switch to the pager.
                self.history_search.search_string().to_owned()
            };
        self.insert_string(EditableLineTag::SearchField, search_string);
    }

    /// Handles `history-delete` and `history-pager-delete`: deletes from the history the entry
    /// the history search, the autosuggestion (where it is a whole history entry) or the
    /// history pager's selection shows, and sets the status to whether there was one.
    fn delete_history_entry(&mut self) {
        // Also applies to ordinary history search.
        let is_history_search = !self.history_search.is_at_present();
        let is_autosuggestion = self.is_at_autosuggestion();
        if is_history_search || is_autosuggestion {
            self.input_data.function_set_status(true);
            if is_autosuggestion && !self.autosuggestion.is_whole_item_from_history {
                self.flash_autosuggestion = true;
                self.flash(0..0);
                return;
            }
            self.history.remove(if is_history_search {
                self.history_search.current_result()
            } else {
                &self.autosuggestion.text
            });
            self.history.save();
            if is_history_search {
                self.history_search.handle_deletion();
                self.update_command_line_from_history_search();
            } else {
                self.autosuggestion.clear();
            }
            return;
        }
        if self.history_pager.is_none() {
            self.input_data.function_set_status(false);
            return;
        }
        self.input_data.function_set_status(true);
        if let Some(completion) = self.pager.selected_completion(&self.current_page_rendering) {
            self.history.remove(&completion.completion);
            self.history.save();
            self.fill_history_pager(
                HistoryPagerInvocation::Refresh,
                None,
                SearchDirection::Backward,
            );
        }
    }

    /// Handles `beginning-of-history`, `end-of-history`, `up-line` and `down-line`: moves the
    /// pager's selection a page or a row, the history search to its oldest match or back to the
    /// present, or the cursor to the line above or below, keeping its column relative to the
    /// indentation.
    fn move_up_or_down(&mut self, command: ReadlineCmd) {
        match command {
            ReadlineCmd::BeginningOfHistory | ReadlineCmd::EndOfHistory => {
                let up = command == ReadlineCmd::BeginningOfHistory;
                if self.is_navigating_pager_contents() {
                    self.select_completion_in_direction(
                        if up {
                            SelectionMotion::PageNorth
                        } else {
                            SelectionMotion::PageSouth
                        },
                        false,
                    );
                } else if self.history_search.active() {
                    if up {
                        self.history_search.go_to_oldest();
                    } else {
                        self.history_search.go_to_present();
                    }
                    self.update_command_line_from_history_search();
                }
            }
            ReadlineCmd::UpLine | ReadlineCmd::DownLine => {
                if self.is_navigating_pager_contents() {
                    // We are already navigating pager contents.
                    let direction = if command == ReadlineCmd::DownLine {
                        // Down arrow is always south.
                        SelectionMotion::South
                    } else if self.selection_is_at_top() {
                        // Up arrow, but we are in the first column and first row. End navigation.
                        SelectionMotion::Deselect
                    } else {
                        // Up arrow, go north.
                        SelectionMotion::North
                    };

                    // Now do the selection.
                    self.select_completion_in_direction(direction, false);
                } else if !self.pager.is_empty() {
                    // We pressed a direction with a non-empty pager, begin navigation.
                    self.select_completion_in_direction(
                        if command == ReadlineCmd::DownLine {
                            SelectionMotion::South
                        } else {
                            SelectionMotion::North
                        },
                        false,
                    );
                } else {
                    // Not navigating the pager contents.
                    let (elt, el) = self.active_edit_line();
                    if let Some(target) = offset_on_adjacent_line(
                        el.text(),
                        el.position(),
                        command == ReadlineCmd::UpLine,
                    ) {
                        self.update_buff_pos(elt, Some(target));
                    }
                }
            }
            _ => unreachable!(
                "handle_readline_command passes only the up and down motion commands here"
            ),
        }
    }

    /// Handles `suppress-autosuggestion`, `accept-autosuggestion` and `expand-abbr`: removes or
    /// accepts the autosuggestion, or expands the abbreviation at the cursor, and sets the
    /// status to whether there was one.
    fn handle_autosuggestion_or_abbreviation(&mut self, command: ReadlineCmd) {
        match command {
            ReadlineCmd::SuppressAutosuggestion => {
                self.suppress_autosuggestion = true;
                let success = self.is_at_line_with_autosuggestion();
                self.autosuggestion.clear();
                // Return true if we had a suggestion to clear.
                self.input_data.function_set_status(success);
            }
            ReadlineCmd::AcceptAutosuggestion => {
                let success = self.is_at_line_with_autosuggestion();
                if success {
                    self.accept_autosuggestion(AutosuggestionPortion::Count(usize::MAX));
                }
                self.input_data.function_set_status(success);
            }
            ReadlineCmd::ExpandAbbr => {
                if self.expand_abbreviation_at_cursor(1) {
                    self.input_data.function_set_status(true);
                } else {
                    self.input_data.function_set_status(false);
                }
            }
            _ => unreachable!(
                "handle_editing_command passes only the autosuggestion and abbreviation commands \
                 here"
            ),
        }
    }

    /// Clears the screen and draws the prompt and the command line again, running the prompt
    /// anew; `clear-screen` does this, and the reader does it where the screen's contents are
    /// lost.
    pub(super) fn clear_screen_and_repaint(&mut self) {
        self.with_parser(|parser| parser.libdata_mut().is_repaint = true);

        // Clear the screen.
        // This is subtle: We first clear, draw the old prompt,
        // and *then* reexecute the prompt and overdraw it.
        // This removes the flicker,
        // while keeping the prompt up-to-date.
        Outputter::stdoutput()
            .borrow_mut()
            .write_command(ClearScreen);
        self.screen
            .set_position_in_viewport("screen clear", Some(0));
        self.screen.reset_line(/*repaint_prompt=*/ true);
        self.layout_and_repaint(L!("readline"));

        self.exec_prompt(true, false);
        self.screen.reset_line(/*repaint_prompt=*/ true);
        self.layout_and_repaint(L!("readline"));
        self.force_exec_prompt_and_repaint = false;
        self.with_parser(|parser| parser.libdata_mut().is_repaint = false);
    }
}

/// Returns what a history search command searches the history by: the whole line, a prefix of
/// it, the token at the cursor or the last token.
fn history_search_mode(command: ReadlineCmd) -> SearchMode {
    match command {
        ReadlineCmd::HistoryTokenSearchBackward | ReadlineCmd::HistoryTokenSearchForward => {
            SearchMode::Token
        }
        ReadlineCmd::HistoryLastTokenSearchBackward
        | ReadlineCmd::HistoryLastTokenSearchForward => SearchMode::LastToken,
        ReadlineCmd::HistoryPrefixSearchBackward | ReadlineCmd::HistoryPrefixSearchForward => {
            SearchMode::Prefix
        }
        ReadlineCmd::HistorySearchBackward | ReadlineCmd::HistorySearchForward => SearchMode::Line,
        _ => unreachable!("search_history is called only with the history search commands"),
    }
}

/// Returns the direction a history search command moves the search in: backward to older
/// entries or forward to newer ones.
fn history_search_direction(command: ReadlineCmd) -> SearchDirection {
    match command {
        ReadlineCmd::HistorySearchBackward
        | ReadlineCmd::HistoryTokenSearchBackward
        | ReadlineCmd::HistoryLastTokenSearchBackward
        | ReadlineCmd::HistoryPrefixSearchBackward => SearchDirection::Backward,
        ReadlineCmd::HistorySearchForward
        | ReadlineCmd::HistoryTokenSearchForward
        | ReadlineCmd::HistoryLastTokenSearchForward
        | ReadlineCmd::HistoryPrefixSearchForward => SearchDirection::Forward,
        _ => unreachable!("search_history is called only with the history search commands"),
    }
}

/// Returns the offset in `text` that `up-line` (`up`) or `down-line` moves the cursor to from
/// `position`: on the line above or below, at the same column relative to the two lines'
/// indentation. Returns `None` where there is no line in that direction.
fn offset_on_adjacent_line(text: &wstr, position: usize, up: bool) -> Option<usize> {
    let (Ok(line_old), Ok(line_count)) = (
        i32::try_from(get_line_from_offset(text, position)),
        i32::try_from(lineno(text, text.len()) - 1),
    ) else {
        unreachable!(
            "a command line has fewer than 2^31 lines: their newlines alone would take 8 GiB"
        );
    };

    let line_new = if up { line_old - 1 } else { line_old + 1 };

    if !(0..=line_count).contains(&line_new) {
        return None;
    }
    let indents = compute_indents(text);
    let (Some(base_pos_new), Some(base_pos_old)) = (
        get_offset_from_line(text, line_new),
        get_offset_from_line(text, line_old),
    ) else {
        unreachable!(
            "both lines exist: the cursor stands on the old one, and the new one is within the \
             line count"
        );
    };

    let indent_old = indents[std::cmp::min(indents.len() - 1, base_pos_old)];
    let indent_new = indents[std::cmp::min(indents.len() - 1, base_pos_new)];
    let (Ok(indent_old), Ok(indent_new), Ok(line_offset_old), Ok(spaces_per_indent)) = (
        isize::try_from(indent_old),
        isize::try_from(indent_new),
        isize::try_from(position - base_pos_old),
        isize::try_from(SPACES_PER_INDENT),
    ) else {
        unreachable!(
            "an indentation level, an offset into the command line (which, held in memory, is \
             shorter than isize::MAX) and the indentation width all fit in an isize"
        );
    };

    get_offset(
        text,
        line_new,
        line_offset_old - spaces_per_indent * (indent_new - indent_old),
    )
}

#[cfg(test)]
mod tests {
    //! The readline commands as `bind` documents them (`doc_src/cmds/bind.rst`,
    //! "Special input functions"), run through `handle_readline_command` on a
    //! reader whose command line is written with `^` at the cursor.

    use super::super::autosuggestion::Autosuggestion;
    use super::super::tests::{
        after, assert_edits, assert_kills, run, with_cursor_marked, with_reader,
    };
    use super::super::{CursorEndMode, CursorSelectionMode, EditableLineTag, Reader};
    use crate::history::PersistenceMode;
    use crate::input::{ReadlineCmd, input_function_get_code, input_function_get_names};
    use crate::kill::kill_entries;
    use crate::prelude::*;

    mod dispatch {
        use super::{input_function_get_code, input_function_get_names, run, with_reader};

        /// Verifies: REQ-SHELL-265. Technique: exhaustive. Oracle: invariant.
        ///
        /// Every command name `bind --function-names` lists reaches a handler
        /// of `handle_readline_command` without a panic, on a line with the
        /// cursor inside, at its end and on an empty line: none falls through
        /// to the `unreachable!` of the second level of the dispatch.
        #[test]
        fn every_bindable_command_runs_without_reaching_the_unreachable_arm() {
            let names = input_function_get_names();
            assert!(names.len() > 100, "the table lists {} names", names.len());
            for name in names {
                let command =
                    input_function_get_code(name).expect("every listed name has a command");
                for before in ["echo ^ab cd", "ab^", "^"] {
                    with_reader(before, |reader| run(reader, &[command]));
                }
            }
        }
    }

    mod execute {
        use super::{ReadlineCmd, run, with_cursor_marked, with_reader};

        /// Runs `execute` on a reader that checks the syntax, as the
        /// interactive reader does, and gives the line after it and whether
        /// the reader finished reading.
        fn executed(before: &str) -> (String, bool) {
            with_reader(before, |reader| {
                reader.conf.syntax_check_ok = true;
                run(reader, &[ReadlineCmd::Execute]);
                (with_cursor_marked(reader), reader.rls().finished)
            })
        }

        /// Verifies: REQ-SHELL-283. Technique: decision-table. Oracle: specification.
        ///
        /// `execute` on an incomplete command line (an open block, an open
        /// quote, an escaped line end) inserts a newline at the cursor and
        /// keeps reading.
        #[test]
        fn execute_on_an_incomplete_line_inserts_a_newline() {
            for (before, expected) in [
                ("begin^", "begin\n^"),
                ("echo 'a^", "echo 'a\n^"),
                ("echo a \\^", "echo a \\\n^"),
                ("echo a\\^ b", "echo a\\\n^ b"),
                ("ec^ho a \\", "echo a \\\n^"),
            ] {
                assert_eq!(executed(before), (expected.to_owned(), false), "{before:?}");
            }
        }

        /// Verifies: REQ-SHELL-283. Technique: decision-table. Oracle: specification.
        ///
        /// `execute` on a complete command line finishes reading it, with the
        /// cursor at its end, and adds it to the history.
        #[test]
        fn execute_on_a_complete_line_finishes_and_records_it() {
            assert_eq!(executed("ec^ho hi"), ("echo hi^".to_owned(), true));
            // The private history is shared by the readers of the process,
            // so what counts is the newest item once the pending ones (those
            // whose command has not yet run) are resolved.
            let newest = with_reader("echo recorded once^", |reader| {
                reader.conf.syntax_check_ok = true;
                run(reader, &[ReadlineCmd::Execute]);
                reader.history.resolve_pending();
                reader
                    .history
                    .item_at_index(1)
                    .map(|item| item.str().to_string())
            });
            assert_eq!(newest.as_deref(), Some("echo recorded once"));
        }

        /// Verifies: REQ-SHELL-283. Technique: decision-table. Oracle: invariant.
        ///
        /// `execute` on a command line with a syntax error neither runs it nor
        /// changes it.
        #[test]
        fn execute_on_a_syntax_error_keeps_the_line() {
            assert_eq!(executed("echo )^"), ("echo )^".to_owned(), false));
        }
    }

    mod cancel {
        use super::{ReadlineCmd, after, run, with_cursor_marked, with_reader};

        /// Verifies: REQ-SHELL-284. Technique: partition. Oracle: specification.
        ///
        /// `clear-commandline` empties the command line, as one edit that
        /// `undo` takes back.
        #[test]
        fn clear_commandline_empties_the_line_as_one_edit() {
            assert_eq!(after("ab^c", &[ReadlineCmd::ClearCommandline]), "^");
            assert_eq!(
                after("ab^c", &[ReadlineCmd::ClearCommandline, ReadlineCmd::Undo]),
                "ab^c"
            );
            assert_eq!(after("^", &[ReadlineCmd::ClearCommandline]), "^");
        }

        /// Verifies: REQ-SHELL-284. Technique: partition. Oracle: specification.
        ///
        /// `cancel-commandline` starts an empty command line.
        #[test]
        fn cancel_commandline_starts_an_empty_line() {
            assert_eq!(after("ab^c", &[ReadlineCmd::CancelCommandline]), "^");
            assert_eq!(
                after(
                    "abc^",
                    &[ReadlineCmd::Repaint, ReadlineCmd::CancelCommandline]
                ),
                "^"
            );
        }

        /// Verifies: REQ-SHELL-284. Technique: decision-table. Oracle: invariant.
        ///
        /// Where the reader exits on an interrupt, both commands end it with a
        /// failing status and leave the command line.
        #[test]
        fn cancel_on_a_reader_that_exits_on_interrupt_ends_it() {
            for command in [
                ReadlineCmd::CancelCommandline,
                ReadlineCmd::ClearCommandline,
            ] {
                let outcome = with_reader("ab^c", |reader| {
                    reader.conf.exit_on_interrupt = true;
                    run(reader, &[command]);
                    (
                        with_cursor_marked(reader),
                        reader.exit_loop_requested,
                        reader.parser().last_status(),
                    )
                });
                assert_eq!(outcome, ("ab^c".to_owned(), true, 1), "{command:?}");
            }
        }
    }

    mod no_ops {
        use super::{ReadlineCmd, assert_edits};

        /// Verifies: REQ-SHELL-265. Technique: partition. Oracle: invariant.
        ///
        /// `self-insert`, `self-insert-notfirst`, `get-key`, `and` and `or`
        /// act in the input layer, before a command reaches the reader:
        /// handed to the reader they leave the command line.
        #[test]
        fn input_layer_commands_leave_the_command_line() {
            for command in [
                ReadlineCmd::SelfInsert,
                ReadlineCmd::SelfInsertNotFirst,
                ReadlineCmd::GetKey,
                ReadlineCmd::FuncAnd,
                ReadlineCmd::FuncOr,
            ] {
                assert_edits(&[("a^b", &[command], "a^b")]);
            }
        }
    }

    /// The command line `before` with `suggestion` as its autosuggestion (a
    /// whole history item, suggested for the whole line) after `commands`,
    /// with `^` where the cursor ended, and the status the last command set.
    fn suggested(before: &str, suggestion: &str, commands: &[ReadlineCmd]) -> (String, bool) {
        with_reader(before, |reader| {
            reader.autosuggestion = Autosuggestion {
                text: WString::from_str(suggestion),
                search_string_range: 0..reader.command_line.len(),
                icase_matched_codepoints: None,
                is_whole_item_from_history: true,
            };
            run(reader, commands);
            (
                with_cursor_marked(reader),
                reader.input_data.function_status,
            )
        })
    }

    /// Adds `items` to the reader's history, oldest first, so that a search
    /// finds them at once.
    fn remember(reader: &mut Reader<'_>, items: &[&str]) {
        let history = reader.history.clone();
        for item in items {
            history.add_pending_with_file_detection(
                &WString::from_str(item),
                &reader.parser().variables,
                PersistenceMode::Memory,
            );
        }
        history.resolve_pending();
    }

    /// Whether the reader's history holds `item`.
    fn history_holds(reader: &Reader<'_>, item: &str) -> bool {
        (1..=reader.history.size()).any(|index| {
            reader
                .history
                .item_at_index(index)
                .is_some_and(|found| found.str() == item)
        })
    }

    mod autosuggestion {
        use super::{ReadlineCmd, suggested};

        /// Verifies: REQ-SHELL-278. Technique: partition. Oracle: specification.
        ///
        /// At the end of the command line, `forward-char`, `end-of-line`,
        /// `end-of-buffer` and `accept-autosuggestion` accept the whole
        /// suggestion, `forward-single-char` one character of it, and the
        /// word and token motions one word or argument of it.
        #[test]
        fn motions_at_the_end_accept_their_part_of_the_suggestion() {
            for (command, expected) in [
                (ReadlineCmd::ForwardChar, "git checkout main^"),
                (ReadlineCmd::EndOfLine, "git checkout main^"),
                (ReadlineCmd::EndOfBuffer, "git checkout main^"),
                (ReadlineCmd::AcceptAutosuggestion, "git checkout main^"),
                (ReadlineCmd::ForwardSingleChar, "git che^"),
                (ReadlineCmd::ForwardWordEmacs, "git checkout^"),
                (ReadlineCmd::ForwardBigwordEmacs, "git checkout^"),
                (ReadlineCmd::ForwardWordVi, "git checkout ^"),
                (ReadlineCmd::ForwardToken, "git checkout^"),
            ] {
                assert_eq!(
                    suggested("git ch^", "git checkout main", &[command]).0,
                    expected,
                    "{command:?}"
                );
            }
        }

        /// Verifies: REQ-SHELL-278, REQ-SHELL-269. Technique: partition. Oracle: specification.
        ///
        /// At the end of the command line, `forward-path-component` accepts
        /// one path component of the suggestion.
        #[test]
        fn forward_path_component_accepts_one_path_component() {
            assert_eq!(
                suggested(
                    "ls /us^",
                    "ls /usr/local",
                    &[ReadlineCmd::ForwardPathComponent]
                )
                .0,
                "ls /usr/^"
            );
        }

        /// Verifies: REQ-SHELL-278. Technique: partition. Oracle: specification.
        ///
        /// `forward-char-passive` moves only the cursor and accepts nothing,
        /// away from the end of the line the motions move the cursor as
        /// without a suggestion, and a suggestion with nothing beyond the
        /// line leaves `forward-token` nothing to accept.
        #[test]
        fn passive_and_inner_motions_accept_nothing() {
            assert_eq!(
                suggested(
                    "git ch^",
                    "git checkout main",
                    &[ReadlineCmd::ForwardCharPassive]
                )
                .0,
                "git ch^"
            );
            assert_eq!(
                suggested("git ^ch", "git checkout main", &[ReadlineCmd::ForwardChar]).0,
                "git c^h"
            );
            assert_eq!(
                suggested("git^", "git", &[ReadlineCmd::ForwardToken]).0,
                "git^"
            );
        }

        /// Verifies: REQ-SHELL-278. Technique: decision-table. Oracle: specification.
        ///
        /// `accept-autosuggestion` and `suppress-autosuggestion` report
        /// whether there was a suggestion; suppressing removes it, so that
        /// accepting afterwards finds none.
        #[test]
        fn accepting_and_suppressing_report_whether_there_was_a_suggestion() {
            assert_eq!(
                suggested(
                    "git ch^",
                    "git checkout",
                    &[ReadlineCmd::SuppressAutosuggestion]
                ),
                ("git ch^".to_owned(), true)
            );
            assert_eq!(
                suggested(
                    "git ch^",
                    "git checkout",
                    &[
                        ReadlineCmd::SuppressAutosuggestion,
                        ReadlineCmd::AcceptAutosuggestion
                    ]
                ),
                ("git ch^".to_owned(), false)
            );
            assert_eq!(
                suggested("git ch^", "", &[ReadlineCmd::SuppressAutosuggestion]),
                ("git ch^".to_owned(), false)
            );
        }
    }

    mod history_search {
        use super::{
            Autosuggestion, ReadlineCmd, history_holds, remember, run, with_cursor_marked,
            with_reader,
        };
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-276. Technique: state-transition. Oracle: specification.
        ///
        /// `history-search-backward` and `-forward` step through the items
        /// that contain the text the search began with, newest first, stay
        /// at the oldest where there is none older, and past the newest end
        /// give the original text back.
        #[test]
        fn history_search_steps_through_matches_and_back_to_the_text() {
            let steps = with_reader("zqline^", |reader| {
                remember(reader, &["zqline one", "unrelated", "zqline two"]);
                let mut steps = Vec::new();
                for command in [
                    ReadlineCmd::HistorySearchBackward,
                    ReadlineCmd::HistorySearchBackward,
                    ReadlineCmd::HistorySearchBackward,
                    ReadlineCmd::HistorySearchForward,
                    ReadlineCmd::HistorySearchForward,
                ] {
                    run(reader, &[command]);
                    steps.push(reader.command_line.text().to_string());
                }
                steps
            });
            assert_eq!(
                steps,
                [
                    "zqline two",
                    "zqline one",
                    "zqline one",
                    "zqline two",
                    "zqline"
                ]
            );
        }

        /// Verifies: REQ-SHELL-276. Technique: partition. Oracle: specification.
        ///
        /// The prefix search finds only items that start with the text and
        /// leaves the cursor after it; the token searches replace only the
        /// token under the cursor.
        #[test]
        fn prefix_and_token_searches_match_their_part_of_the_line() {
            let prefix = with_reader("zqpre^", |reader| {
                remember(reader, &["zqpre start", "x zqpre"]);
                run(reader, &[ReadlineCmd::HistoryPrefixSearchBackward]);
                with_cursor_marked(reader)
            });
            assert_eq!(prefix, "zqpre^ start");
            for command in [
                ReadlineCmd::HistoryTokenSearchBackward,
                ReadlineCmd::HistoryLastTokenSearchBackward,
            ] {
                let token = with_reader("echo zqtok^", |reader| {
                    remember(reader, &["cat zqtok-file"]);
                    run(reader, &[command]);
                    reader.command_line.text().to_string()
                });
                assert_eq!(token, "echo zqtok-file", "{command:?}");
            }
        }

        /// Verifies: REQ-SHELL-276. Technique: state-transition. Oracle: specification.
        ///
        /// During a search that has met every match, `beginning-of-history`
        /// goes to the oldest match and `end-of-history` back to the text the
        /// search began with.
        #[test]
        fn history_ends_move_the_search_to_its_ends() {
            let ends = with_reader("zqend^", |reader| {
                remember(reader, &["zqend old", "zqend mid", "zqend new"]);
                run(
                    reader,
                    &[
                        ReadlineCmd::HistorySearchBackward,
                        ReadlineCmd::HistorySearchBackward,
                        ReadlineCmd::HistorySearchBackward,
                        ReadlineCmd::HistorySearchForward,
                        ReadlineCmd::HistorySearchForward,
                        ReadlineCmd::BeginningOfHistory,
                    ],
                );
                let oldest = reader.command_line.text().to_string();
                run(reader, &[ReadlineCmd::EndOfHistory]);
                (oldest, reader.command_line.text().to_string())
            });
            assert_eq!(ends, ("zqend old".to_owned(), "zqend".to_owned()));
        }

        /// Verifies: REQ-SHELL-276. Technique: boundary. Oracle: specification.
        ///
        /// A search without a match leaves the command line, and the history
        /// end commands without a search leave it too.
        #[test]
        fn a_search_without_a_match_leaves_the_line() {
            let shown_after = with_reader("zqnothing-matches-this^", |reader| {
                run(
                    reader,
                    &[
                        ReadlineCmd::HistorySearchBackward,
                        ReadlineCmd::BeginningOfHistory,
                        ReadlineCmd::EndOfHistory,
                    ],
                );
                (with_cursor_marked(reader), reader.history_search.active())
            });
            assert_eq!(shown_after, ("zqnothing-matches-this^".to_owned(), false));
        }

        /// Verifies: REQ-SHELL-276, REQ-SHELL-278. Technique: partition. Oracle: specification.
        ///
        /// A line search skips the item the autosuggestion already shows,
        /// since the person sees it.
        #[test]
        fn a_line_search_skips_the_suggested_item() {
            let found = with_reader("zqskip^", |reader| {
                remember(reader, &["zqskip older", "zqskip newer"]);
                reader.autosuggestion = Autosuggestion {
                    text: L!("zqskip newer").to_owned(),
                    search_string_range: 0..6,
                    icase_matched_codepoints: None,
                    is_whole_item_from_history: true,
                };
                run(reader, &[ReadlineCmd::HistorySearchBackward]);
                reader.command_line.text().to_string()
            });
            assert_eq!(found, "zqskip older");
        }

        /// Verifies: REQ-SHELL-277. Technique: decision-table. Oracle: specification.
        ///
        /// `history-delete` deletes the item a search shows, or the whole
        /// history item the autosuggestion shows, and reports success; a
        /// suggestion that is no whole item is kept, and with neither there
        /// is nothing to delete.
        #[test]
        fn history_delete_deletes_the_shown_item() {
            let searched = with_reader("zqdel^", |reader| {
                remember(reader, &["zqdel searched"]);
                run(
                    reader,
                    &[
                        ReadlineCmd::HistorySearchBackward,
                        ReadlineCmd::HistoryDelete,
                    ],
                );
                (
                    history_holds(reader, "zqdel searched"),
                    reader.input_data.function_status,
                )
            });
            assert_eq!(searched, (false, true));
            for (whole, kept) in [(true, false), (false, true)] {
                let outcome = with_reader("zqsug^", |reader| {
                    remember(reader, &["zqsug suggested"]);
                    reader.autosuggestion = Autosuggestion {
                        text: L!("zqsug suggested").to_owned(),
                        search_string_range: 0..5,
                        icase_matched_codepoints: None,
                        is_whole_item_from_history: whole,
                    };
                    run(reader, &[ReadlineCmd::HistoryDelete]);
                    let outcome = (
                        history_holds(reader, "zqsug suggested"),
                        reader.input_data.function_status,
                    );
                    reader.history.remove(L!("zqsug suggested"));
                    outcome
                });
                assert_eq!(outcome, (kept, true), "whole item: {whole}");
            }
            let nothing = with_reader("zqnone^", |reader| {
                reader.input_data.function_status = true;
                run(reader, &[ReadlineCmd::HistoryPagerDelete]);
                reader.input_data.function_status
            });
            assert!(!nothing);
        }
    }

    mod history_pager {
        use super::{EditableLineTag, ReadlineCmd, run, with_reader};

        /// Verifies: REQ-SHELL-277. Technique: partition. Oracle: specification.
        ///
        /// `history-pager` opens the pager with the command line's text in
        /// its search field (the line at the cursor of a command of several
        /// lines, the term of a running search), which becomes the line being
        /// edited.
        #[test]
        fn history_pager_searches_for_the_command_line() {
            for (before, expected) in [
                ("zqpager^", "zqpager"),
                ("zq*^", "zq\\*"),
                ("echo a\nzqsecond^", "zqsecond"),
            ] {
                let field = with_reader(before, |reader| {
                    run(reader, &[ReadlineCmd::HistoryPager]);
                    let field = (
                        reader.active_edit_line_tag(),
                        reader
                            .edit_line(EditableLineTag::SearchField)
                            .text()
                            .to_string(),
                    );
                    reader.history_pager = None;
                    field
                });
                assert_eq!(
                    field,
                    (EditableLineTag::SearchField, expected.to_owned()),
                    "{before:?}"
                );
            }
        }

        /// Verifies: REQ-SHELL-277. Technique: state-transition. Oracle: invariant.
        ///
        /// With the pager open, `history-pager` and `pager-toggle-search` move
        /// to older and newer pages, flashing at the ends, and
        /// `history-pager-delete` without a selection deletes nothing; the
        /// command line stays.
        #[test]
        fn history_pager_pages_leave_the_command_line() {
            for (pages, command) in [
                (0..usize::MAX, ReadlineCmd::HistoryPager),
                (0..1, ReadlineCmd::HistoryPager),
                (0..1, ReadlineCmd::PagerToggleSearch),
                (1..2, ReadlineCmd::PagerToggleSearch),
                (0..1, ReadlineCmd::HistoryPagerDelete),
            ] {
                let line = with_reader("zqpages^", |reader| {
                    reader.history_pager = Some(pages.clone());
                    run(reader, &[command]);
                    reader.history_pager = None;
                    reader.command_line.text().to_string()
                });
                assert_eq!(line, "zqpages", "{pages:?} {command:?}");
            }
        }

        /// Verifies: REQ-SHELL-277, REQ-SHELL-276. Technique: state-transition. Oracle: specification.
        ///
        /// Opening the history pager during a history search takes the
        /// search's term into the search field.
        #[test]
        fn history_pager_takes_the_term_of_a_running_search() {
            let field = with_reader("zqterm^", |reader| {
                super::remember(reader, &["zqterm found"]);
                run(
                    reader,
                    &[
                        ReadlineCmd::HistorySearchBackward,
                        ReadlineCmd::HistoryPager,
                    ],
                );
                let field = reader
                    .edit_line(EditableLineTag::SearchField)
                    .text()
                    .to_string();
                reader.history_pager = None;
                field
            });
            assert_eq!(field, "zqterm");
        }
    }

    mod search_field {
        use super::{EditableLineTag, ReadlineCmd, kill_entries, run, with_reader};
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-277, REQ-SHELL-271. Technique: partition. Oracle: specification.
        ///
        /// While the history pager shows its search field, the editing
        /// commands edit the search field and leave the command line.
        #[test]
        fn editing_commands_edit_the_shown_search_field() {
            for (command, expected, killed) in [
                (ReadlineCmd::BackwardKillLine, "", Some("ab cd")),
                (ReadlineCmd::BackwardKillToken, "ab ", Some("cd")),
                (ReadlineCmd::BackwardKillWord, "ab ", Some("cd")),
                (ReadlineCmd::BackwardCharPassive, "ab cd", None),
                (ReadlineCmd::Undo, "", None),
            ] {
                let outcome = with_reader("outer^", |reader| {
                    reader.history_pager = Some(0..1);
                    reader.pager.set_search_field_shown(true);
                    reader.insert_string(EditableLineTag::SearchField, L!("ab cd").to_owned());
                    run(reader, &[command]);
                    let outcome = (
                        reader
                            .edit_line(EditableLineTag::SearchField)
                            .text()
                            .to_string(),
                        reader.command_line.text().to_string(),
                        kill_entries().first().map(ToString::to_string),
                    );
                    reader.history_pager = None;
                    outcome
                });
                assert_eq!(outcome.0, expected, "{command:?}");
                assert_eq!(outcome.1, "outer", "{command:?}");
                if let Some(killed) = killed {
                    assert_eq!(outcome.2.as_deref(), Some(killed), "{command:?}");
                }
            }
        }

        /// Verifies: REQ-SHELL-277, REQ-SHELL-271. Technique: partition. Oracle: specification.
        ///
        /// `kill-token` and `forward-char-passive` act on the search field from
        /// its start.
        #[test]
        fn forward_commands_edit_the_shown_search_field() {
            for (command, expected) in [
                (ReadlineCmd::KillToken, " cd"),
                (ReadlineCmd::ForwardCharPassive, "ab cd"),
            ] {
                let field = with_reader("outer^", |reader| {
                    reader.history_pager = Some(0..1);
                    reader.pager.set_search_field_shown(true);
                    reader.insert_string(EditableLineTag::SearchField, L!("ab cd").to_owned());
                    reader
                        .edit_line_mut(EditableLineTag::SearchField)
                        .set_position(0);
                    run(reader, &[command]);
                    let field = reader
                        .edit_line(EditableLineTag::SearchField)
                        .text()
                        .to_string();
                    reader.history_pager = None;
                    field
                });
                assert_eq!(field, expected, "{command:?}");
            }
        }
    }

    mod edges {
        use super::{
            CursorEndMode, CursorSelectionMode, ReadlineCmd, assert_edits, assert_kills, run,
            with_cursor_marked, with_reader,
        };
        use crate::env::EnvMode;
        use crate::io::IoChain;
        use crate::parser::ParserEnvSetMode;
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-269, REQ-SHELL-271. Technique: boundary. Oracle: specification.
        ///
        /// Word motions and kills at the edges of runs of blanks and of the
        /// line: an argument after a separator, the end of a word from the
        /// line's end, and runs of more than one blank around a word.
        #[test]
        fn word_commands_handle_runs_of_blanks_and_separators() {
            assert_edits(&[
                ("echo a^; b", &[ReadlineCmd::ForwardToken], "echo a; b^"),
                ("ab cd^", &[ReadlineCmd::BackwardWordEnd], "a^b cd"),
                ("a^b", &[ReadlineCmd::BackwardWordEnd], "^ab"),
            ]);
            assert_kills(&[
                ("x a^b  y", &[ReadlineCmd::KillAWord], "x ^y", "ab  "),
                ("x  a^b", &[ReadlineCmd::KillAWord], "x^", "  ab"),
                ("^  ab", &[ReadlineCmd::KillInnerWord], "^ab", "  "),
            ]);
        }

        /// Verifies: REQ-SHELL-268, REQ-SHELL-272. Technique: boundary. Oracle: invariant.
        ///
        /// Where the cursor stands on a character (vi's normal mode),
        /// `end-of-line` stops on the line's last character, and with an
        /// inclusive selection `upcase-word` at the last word takes in its
        /// last character.
        #[test]
        fn commands_with_the_cursor_on_a_character_keep_it_on_the_line() {
            let end = with_reader("a^bc", |reader| {
                reader.cursor_end_mode = CursorEndMode::Inclusive;
                run(reader, &[ReadlineCmd::EndOfLine]);
                with_cursor_marked(reader)
            });
            assert_eq!(end, "ab^c");
            let upcased = with_reader("ab ^cd", |reader| {
                reader.cursor_selection_mode = CursorSelectionMode::Inclusive;
                run(reader, &[ReadlineCmd::UpcaseWord]);
                reader.command_line.text().to_string()
            });
            assert_eq!(upcased, "ab CD");
        }

        /// Verifies: REQ-SHELL-284. Technique: partition. Oracle: invariant.
        ///
        /// `cancel-commandline` with a `fish_color_cancel` face set still
        /// starts an empty line.
        #[test]
        fn cancel_commandline_with_a_cancel_colour_starts_an_empty_line() {
            let line = with_reader("ab^c", |reader| {
                _ = reader.with_parser(|parser| {
                    parser.set_one(
                        L!("fish_color_cancel"),
                        ParserEnvSetMode::new(EnvMode::GLOBAL),
                        L!("red").to_owned(),
                    )
                });
                run(reader, &[ReadlineCmd::CancelCommandline]);
                _ = reader.with_parser(|parser| {
                    parser.remove_var(
                        L!("fish_color_cancel"),
                        ParserEnvSetMode::new(EnvMode::GLOBAL),
                    )
                });
                with_cursor_marked(reader)
            });
            assert_eq!(line, "^");
        }

        /// Verifies: REQ-SHELL-392. Technique: state-transition. Oracle: invariant.
        ///
        /// On an empty line, a second directory-history command right after
        /// the first queues no second repaint.
        #[test]
        fn directory_history_words_queue_one_repaint() {
            let forced = with_reader("^", |reader| {
                run(
                    reader,
                    &[
                        ReadlineCmd::PrevdOrBackwardWord,
                        ReadlineCmd::NextdOrForwardWordEmacs,
                    ],
                );
                reader.force_exec_prompt_and_repaint
            });
            assert!(forced);
        }

        /// Verifies: REQ-SHELL-392. Technique: partition. Oracle: invariant.
        ///
        /// `repaint-mode` with a mode prompt that prints something repaints
        /// only the mode prompt, and leaves the command line.
        #[test]
        fn repaint_mode_with_a_mode_prompt_leaves_the_command_line() {
            let line = with_reader("a^b", |reader| {
                _ = reader.with_parser(|parser| {
                    parser.eval(
                        L!("function fish_mode_prompt; echo N; end"),
                        &IoChain::new(),
                    )
                });
                run(
                    reader,
                    &[ReadlineCmd::RepaintMode, ReadlineCmd::RepaintMode],
                );
                let painted = reader.mode_prompt_buff.to_string();
                _ = reader.with_parser(|parser| {
                    parser.eval(L!("functions --erase fish_mode_prompt"), &IoChain::new())
                });
                (painted, with_cursor_marked(reader))
            });
            assert_eq!(line, ("N".to_owned(), "a^b".to_owned()));
        }
    }

    mod completion_pager {
        use super::{
            EditableLineTag, Reader, ReadlineCmd, history_holds, remember, run, with_cursor_marked,
            with_reader,
        };
        use crate::io::IoChain;
        use crate::key::ViewportPosition;
        use crate::prelude::*;

        /// Turns completion on for the reader and lets `zqtool` complete the
        /// blank-separated `words`.
        fn complete_the_test_command_with(reader: &mut Reader<'_>, words: &str) {
            reader.conf.complete_ok = true;
            let mut script = WString::from_str("complete -e -c zqtool; complete -c zqtool -x -a '");
            script.push_str(words);
            script.push('\'');
            _ = reader.with_parser(|parser| parser.eval(&script, &IoChain::new()));
        }

        /// Takes back what `complete_the_test_command_with` set up for `zqtool`.
        fn forget_the_test_command(reader: &mut Reader<'_>) {
            _ = reader
                .with_parser(|parser| parser.eval(L!("complete -e -c zqtool"), &IoChain::new()));
        }

        /// Runs `commands` on a reader whose command line is `before` and
        /// whose `zqtool` completes `alpha`, `beta` and `gamma`, repainting
        /// after each command as the read loop does (which lays the pager
        /// out), and gives the line after each command.
        fn paged(before: &str, commands: &[ReadlineCmd]) -> Vec<String> {
            with_reader(before, |reader| {
                complete_the_test_command_with(reader, "alpha beta gamma");
                let mut lines = Vec::new();
                for &command in commands {
                    run(reader, &[command]);
                    reader.layout_and_repaint(L!("test"));
                    lines.push(with_cursor_marked(reader));
                }
                forget_the_test_command(reader);
                lines
            })
        }

        /// Verifies: REQ-SHELL-280. Technique: partition. Oracle: specification.
        ///
        /// `complete` with one matching completion replaces the token by it
        /// and adds a space; with several it inserts nothing and shows them,
        /// and pressed again selects them in turn.
        #[test]
        fn complete_inserts_a_unique_match_and_cycles_through_several() {
            assert_eq!(
                paged("zqtool al^", &[ReadlineCmd::Complete]),
                ["zqtool alpha ^"]
            );
            assert_eq!(
                paged(
                    "zqtool ^",
                    &[
                        ReadlineCmd::Complete,
                        ReadlineCmd::Complete,
                        ReadlineCmd::Complete
                    ]
                ),
                ["zqtool ^", "zqtool alpha ^", "zqtool beta ^"]
            );
        }

        /// Verifies: REQ-SHELL-280. Technique: boundary. Oracle: invariant.
        ///
        /// Where the completions do not all fit on the screen, `complete`
        /// inserts their common prefix, and pressed again discloses all of
        /// them and leaves the command line.
        #[test]
        fn complete_again_discloses_completions_that_do_not_fit() {
            let outcome = with_reader("zqtool ^", |reader| {
                let words: Vec<String> =
                    (0..400).map(|number| format!("word{number:03}")).collect();
                complete_the_test_command_with(reader, &words.join(" "));
                run(reader, &[ReadlineCmd::Complete]);
                reader.layout_and_repaint(L!("test"));
                let hidden = reader.current_page_rendering.remaining_to_disclose;
                run(reader, &[ReadlineCmd::Complete]);
                reader.layout_and_repaint(L!("test"));
                forget_the_test_command(reader);
                (
                    hidden > 0,
                    reader.pager.is_fully_disclosed(),
                    with_cursor_marked(reader),
                )
            });
            assert_eq!(outcome, (true, true, "zqtool word^".to_owned()));
        }

        /// Verifies: REQ-SHELL-268. Technique: partition. Oracle: specification.
        ///
        /// While the pager is navigated, `forward-char` selects the next
        /// completion and `backward-char` the previous one, and
        /// `complete-and-search` moves backwards.
        #[test]
        fn character_motions_select_the_next_and_previous_completion() {
            let lines = paged(
                "zqtool ^",
                &[
                    ReadlineCmd::Complete,
                    ReadlineCmd::Complete,
                    ReadlineCmd::ForwardChar,
                    ReadlineCmd::BackwardChar,
                    ReadlineCmd::CompleteAndSearch,
                ],
            );
            assert_eq!(
                lines[1..],
                [
                    "zqtool alpha ^",
                    "zqtool beta ^",
                    "zqtool alpha ^",
                    "zqtool gamma ^"
                ]
            );
        }

        /// Verifies: REQ-SHELL-268. Technique: state-transition. Oracle: invariant.
        ///
        /// While the pager shows completions, the line, page and passive
        /// motions move the selection among them or end it, `up-line` from the
        /// first row and column giving the original token back; the command
        /// line always shows a completion or the original token.
        #[test]
        fn line_and_page_motions_move_the_selection_within_the_pager() {
            let lines = paged(
                "zqtool ^",
                &[
                    ReadlineCmd::Complete,
                    ReadlineCmd::DownLine,
                    ReadlineCmd::UpLine,
                    ReadlineCmd::UpLine,
                    ReadlineCmd::DownLine,
                    ReadlineCmd::ForwardChar,
                    ReadlineCmd::UpLine,
                    ReadlineCmd::ForwardCharPassive,
                    ReadlineCmd::BeginningOfHistory,
                    ReadlineCmd::EndOfHistory,
                ],
            );
            let allowed = [
                "zqtool ^",
                "zqtool alpha ^",
                "zqtool beta ^",
                "zqtool gamma ^",
            ];
            for line in &lines {
                assert!(allowed.contains(&line.as_str()), "{lines:?}");
            }
            assert_eq!(
                lines[1], "zqtool alpha ^",
                "down-line begins the navigation"
            );
            assert_eq!(lines[2], "zqtool ^", "up-line from the first row ends it");
        }

        /// Verifies: REQ-SHELL-268. Technique: boundary. Oracle: specification.
        ///
        /// `forward-char-passive` moves only the cursor: while a completion in
        /// the middle of the line is selected, it neither moves the selection
        /// nor the cursor.
        #[test]
        fn forward_char_passive_leaves_the_pager_selection() {
            let lines = paged(
                "zqtool ^ end",
                &[
                    ReadlineCmd::Complete,
                    ReadlineCmd::Complete,
                    ReadlineCmd::ForwardCharPassive,
                ],
            );
            assert_eq!(lines[1], lines[2]);
        }

        /// Verifies: REQ-SHELL-280, REQ-SHELL-268. Technique: state-transition. Oracle: specification.
        ///
        /// `pager-toggle-search` shows the pager's search field and begins
        /// the navigation, and pressed again hides the field; what is typed
        /// into the field filters the completions.
        #[test]
        fn pager_toggle_search_shows_a_search_field_that_filters() {
            let outcome = with_reader("zqtool ^", |reader| {
                complete_the_test_command_with(reader, "alpha beta gamma");
                run(reader, &[ReadlineCmd::Complete]);
                reader.layout_and_repaint(L!("test"));
                run(reader, &[ReadlineCmd::PagerToggleSearch]);
                reader.layout_and_repaint(L!("test"));
                let shown_field = (
                    reader.pager.is_search_field_shown(),
                    reader.active_edit_line_tag(),
                );
                for character in "gam".chars() {
                    reader.insert_char(EditableLineTag::SearchField, character);
                    reader.layout_and_repaint(L!("test"));
                }
                let filtered = with_cursor_marked(reader);
                run(reader, &[ReadlineCmd::PagerToggleSearch]);
                let hidden = reader.pager.is_search_field_shown();
                forget_the_test_command(reader);
                (shown_field, filtered, hidden)
            });
            assert_eq!(
                outcome,
                (
                    (true, EditableLineTag::SearchField),
                    "zqtool gamma ^".to_owned(),
                    false
                )
            );
        }

        /// Verifies: REQ-SHELL-277. Technique: state-transition. Oracle: specification.
        ///
        /// `history-pager-delete` deletes the item selected in the history
        /// pager from the history.
        #[test]
        fn history_pager_delete_deletes_the_selected_item() {
            let outcome = with_reader("zqtool ^", |reader| {
                remember(reader, &["aqhpdel"]);
                complete_the_test_command_with(reader, "aqhpdel bqhpdel");
                run(reader, &[ReadlineCmd::Complete]);
                reader.layout_and_repaint(L!("test"));
                run(reader, &[ReadlineCmd::Complete]);
                reader.layout_and_repaint(L!("test"));
                let selected = with_cursor_marked(reader);
                reader.history_pager = Some(0..1);
                run(reader, &[ReadlineCmd::HistoryPagerDelete]);
                reader.history_pager = None;
                forget_the_test_command(reader);
                (
                    selected,
                    history_holds(reader, "aqhpdel"),
                    reader.input_data.function_status,
                )
            });
            assert_eq!(outcome, ("zqtool aqhpdel ^".to_owned(), false, true));
        }

        /// Verifies: REQ-SHELL-280. Technique: state-transition. Oracle: invariant.
        ///
        /// A left click on a completion of the painted pager selects it, and
        /// a click on the completion already selected changes nothing.
        #[test]
        fn a_click_on_a_completion_selects_it() {
            let lines = with_reader("zqtool ^", |reader| {
                complete_the_test_command_with(reader, "alpha beta gamma");
                run(
                    reader,
                    &[ReadlineCmd::ClearScreenAndRepaint, ReadlineCmd::Complete],
                );
                reader.layout_and_repaint(L!("test"));
                let mut lines = Vec::new();
                for _ in 0..2 {
                    reader.mouse_left_click(ViewportPosition { x: 0, y: 1 });
                    lines.push(with_cursor_marked(reader));
                }
                forget_the_test_command(reader);
                lines
            });
            assert_eq!(lines, ["zqtool alpha ^", "zqtool alpha ^"]);
        }
    }

    mod abbreviation {
        use super::{ReadlineCmd, run, with_cursor_marked, with_reader};
        use crate::io::IoChain;
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-281. Technique: decision-table. Oracle: specification.
        ///
        /// `expand-abbr` replaces the word under the cursor by its
        /// abbreviation's expansion and reports success, and reports failure
        /// where the word is no abbreviation.
        #[test]
        fn expand_abbr_expands_the_word_under_the_cursor() {
            for (before, expected) in [
                ("zqab^", ("echo expanded^", true)),
                ("zqother^", ("zqother^", false)),
            ] {
                let outcome = with_reader(before, |reader| {
                    reader.conf.expand_abbrev_ok = true;
                    _ = reader.with_parser(|parser| {
                        parser.eval(L!("abbr --add zqab 'echo expanded'"), &IoChain::new())
                    });
                    run(reader, &[ReadlineCmd::ExpandAbbr]);
                    let outcome = (
                        with_cursor_marked(reader),
                        reader.input_data.function_status,
                    );
                    _ = reader.with_parser(|parser| {
                        parser.eval(L!("abbr --erase zqab"), &IoChain::new())
                    });
                    outcome
                });
                assert_eq!(outcome, (expected.0.to_owned(), expected.1), "{before:?}");
            }
        }
    }

    mod mouse {
        use super::{ReadlineCmd, run, with_cursor_marked, with_reader};
        use crate::key::ViewportPosition;

        /// Verifies: REQ-SHELL-268. Technique: partition, boundary. Oracle: invariant.
        ///
        /// A left click on the painted command line moves the cursor to the
        /// clicked column, past the end to the line's end, and below the
        /// last line onto the last line.
        #[test]
        fn a_click_moves_the_cursor_to_the_clicked_column() {
            let cursors = with_reader("abcdef^", |reader| {
                run(reader, &[ReadlineCmd::ClearScreenAndRepaint]);
                let mut cursors = Vec::new();
                for (x, y) in [(2, 0), (0, 0), (40, 0), (3, 5)] {
                    reader.mouse_left_click(ViewportPosition { x, y });
                    cursors.push(with_cursor_marked(reader));
                }
                cursors
            });
            assert_eq!(cursors, ["ab^cdef", "^abcdef", "abcdef^", "abc^def"]);
        }
    }
}
