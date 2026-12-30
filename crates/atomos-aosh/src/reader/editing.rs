// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/reader/reader.rs`; the text-editing commands
//! split from the reader into a function per group of commands, and tested.
//!
//! The readline commands that edit the command line's text and move through it
//! by characters, words, tokens and jumps (fish's `doc_src/cmds/bind.rst`):
//! killing, yanking, deleting, changing case, transposing, selecting, undoing,
//! inserting lines and jumping to characters and brackets. `commands.rs`
//! dispatches to them.

use std::borrow::Cow;

use atomos_aosh_widestring::word_char::WordCharClass;

use super::word_motion::{MoveWordDir, MoveWordStyle};
use super::{
    CursorEndMode, CursorSelectionMode, EditableLineTag, JumpDirection, JumpPrecision, Kill,
    Reader, SelectionData,
    autosuggestion::{AutosuggestionPortion, combine_command_and_autosuggestion},
    readline::check_exit_loop_maybe_warning,
};
use crate::{
    builtins::STATUS_CMD_OK,
    editable_line::range_of_line_at_cursor,
    env::Statuses,
    input::{InputEventQueuerExt as _, ReadlineCmd},
    kill::{kill_yank, kill_yank_rotate},
    pager::SelectionMotion,
    parse_util::{get_cmdsubst_extent, get_token_extent},
    prelude::*,
    reader::word_motion::bigword_class,
    tokenizer::{TokFlags, TokenType, Tokenizer},
};

impl Reader<'_> {
    /// Handles `kill-line` and `backward-kill-line`: kills from the cursor to the end of its
    /// line (or the newline there), or from the start of its line (at least one character) to
    /// the cursor, joining the kill ring's last item when the same command killed it.
    pub(super) fn kill_to_line_edge(&mut self, command: ReadlineCmd) {
        match command {
            ReadlineCmd::KillLine => {
                let (elt, el) = self.active_edit_line();
                let position = el.position();

                let begin = position;
                let mut end = begin
                    + el.text()[begin..]
                        .chars()
                        .take_while(|&c| c != '\n')
                        .count();

                if end == begin && end < el.len() {
                    end += 1;
                }

                let range = begin..end;
                if !range.is_empty() {
                    self.data.kill(
                        elt,
                        range,
                        Kill::Append,
                        self.rls().last_cmd != Some(ReadlineCmd::KillLine),
                    );
                }
            }
            ReadlineCmd::BackwardKillLine => {
                let (elt, el) = self.active_edit_line();
                let position = el.position();
                if position == 0 {
                    return;
                }
                let text = el.text();

                let end = position;
                let mut begin = position;

                // make sure we delete at least one character (see fish-shell issue 580)
                begin -= 1;

                // Delete until we hit a newline, or the beginning of the string.
                while begin != 0 && text.as_char_slice()[begin] != '\n' {
                    begin -= 1;
                }

                // If we landed on a newline, don't delete it.
                if text.as_char_slice()[begin] == '\n' {
                    begin += 1;
                }
                assert!(end >= begin);
                let len = std::cmp::max(end - begin, 1);
                if elt == EditableLineTag::Commandline {
                    self.suppress_autosuggestion = true;
                }
                self.data.kill(
                    elt,
                    end - len..end,
                    Kill::Prepend,
                    self.rls().last_cmd != Some(ReadlineCmd::BackwardKillLine),
                );
            }
            _ => unreachable!(
                "handle_editing_command passes only kill-line and backward-kill-line here"
            ),
        }
    }

    /// Handles `kill-whole-line` and `kill-inner-line`: kills the cursor's whole line, with the
    /// newline that ends it (or, on the last line, the one before it) for `kill-whole-line`, and
    /// without for `kill-inner-line`.
    pub(super) fn kill_whole_or_inner_line(&mut self, command: ReadlineCmd) {
        // The first matches the emacs behaviour here: "kills the entire line including
        // the following newline".
        // The second does not kill the following newline
        let (elt, el) = self.active_edit_line();
        let text = el.text();
        let position = el.position();

        // Back up to the character just past the previous newline, or go to the beginning
        // of the command line. Note that if the position is on a newline, visually this
        // looks like the cursor is at the end of a line. Therefore that newline is NOT the
        // beginning of a line; this justifies the -1 check.
        let mut begin = position
            - text[..position]
                .chars()
                .rev()
                .take_while(|&c| c != '\n')
                .count();

        // Push end forwards to just past the next newline, or just past the last char.
        let mut end = position;
        loop {
            if end == text.len() {
                if command == ReadlineCmd::KillWholeLine && begin > 0 {
                    // We are on the last line. Delete the newline in the beginning to clear
                    // this line.
                    begin -= 1;
                }
                break;
            }
            if text.as_char_slice()[end] == '\n' {
                if command == ReadlineCmd::KillWholeLine {
                    end += 1;
                }
                break;
            }
            end += 1;
        }

        assert!(end >= begin);

        if end > begin {
            self.data.kill(
                elt,
                begin..end,
                Kill::Append,
                self.rls().last_cmd != Some(command),
            );
        }
    }

    /// Handles `yank` and `yank-pop`: inserts the kill ring's newest item at the cursor, or,
    /// right after a yank, replaces the yanked text with the next older item.
    pub(super) fn yank_or_rotate(&mut self, command: ReadlineCmd) {
        match command {
            ReadlineCmd::Yank => {
                let yank_str = kill_yank();
                let yank_len = yank_str.len();
                self.data
                    .insert_string(self.active_edit_line_tag(), yank_str);
                self.rls_mut().yank_len = yank_len;
                if yank_len != 0 && self.cursor_end_mode == CursorEndMode::Inclusive {
                    let (_elt, el) = self.active_edit_line();
                    self.update_buff_pos(self.active_edit_line_tag(), Some(el.position() - 1));
                }
            }
            ReadlineCmd::YankPop => {
                if self.rls().yank_len != 0 {
                    let (elt, el) = self.active_edit_line();
                    let yank_str = kill_yank_rotate();
                    let new_yank_len = yank_str.len();
                    let bias = usize::from(self.cursor_end_mode == CursorEndMode::Inclusive);
                    let begin = el.position() + bias - self.rls().yank_len;
                    let end = el.position() + bias;
                    self.suppress_autosuggestion = true;
                    self.replace_substring(elt, begin..end, yank_str);
                    self.update_buff_pos(elt, None);
                    self.rls_mut().yank_len = new_yank_len;
                }
            }
            _ => unreachable!("handle_editing_command passes only yank and yank-pop here"),
        }
    }

    /// Handles `backward-delete-char`, `delete-char`, `delete-or-exit` and `exit`: deletes the
    /// character before or at the cursor, or ends the reader with a successful status
    /// (`delete-or-exit` only on an empty line).
    pub(super) fn delete_char_or_exit(&mut self, command: ReadlineCmd) {
        match command {
            ReadlineCmd::BackwardDeleteChar => {
                self.delete_char(true);
            }
            ReadlineCmd::Exit => {
                // This is by definition a successful exit, override the status
                self.parser.set_last_statuses(Statuses::just(STATUS_CMD_OK));
                self.exit_loop_requested = true;
                check_exit_loop_maybe_warning(Some(self));
            }
            ReadlineCmd::DeleteOrExit | ReadlineCmd::DeleteChar => {
                // Remove the current character in the character buffer and on the screen using
                // syntax highlighting, etc.
                let (_elt, el) = self.active_edit_line();
                if el.position() < el.len() {
                    self.delete_char(false);
                } else if command == ReadlineCmd::DeleteOrExit && el.is_empty() {
                    // This is by definition a successful exit, override the status
                    self.parser.set_last_statuses(Statuses::just(STATUS_CMD_OK));
                    self.exit_loop_requested = true;
                    check_exit_loop_maybe_warning(Some(self));
                }
            }
            _ => {
                unreachable!("handle_editing_command passes only the delete and exit commands here")
            }
        }
    }

    /// Handles `backward-char`, `backward-char-passive`, `forward-char`, `forward-single-char`
    /// and `forward-char-passive`: moves the cursor one character, or the pager's selection
    /// one column; at the autosuggestion, `forward-char` accepts it whole and
    /// `forward-single-char` one character of it. The passive commands only move the cursor.
    pub(super) fn move_by_char(&mut self, command: ReadlineCmd) {
        match command {
            ReadlineCmd::BackwardChar => {
                let (elt, el) = self.active_edit_line();
                if self.is_navigating_pager_contents() {
                    self.select_completion_in_direction(SelectionMotion::West, false);
                } else if el.position() != 0 {
                    self.update_buff_pos(elt, Some(el.position() - 1));
                }
            }
            ReadlineCmd::BackwardCharPassive => {
                let (elt, el) = self.active_edit_line();
                if el.position() != 0
                    && (elt == EditableLineTag::SearchField || !self.is_navigating_pager_contents())
                {
                    self.update_buff_pos(elt, Some(el.position() - 1));
                }
            }
            ReadlineCmd::ForwardChar | ReadlineCmd::ForwardSingleChar => {
                if self.is_navigating_pager_contents() {
                    self.select_completion_in_direction(SelectionMotion::East, false);
                } else if self.is_at_autosuggestion() {
                    self.accept_autosuggestion(AutosuggestionPortion::Count(
                        if command == ReadlineCmd::ForwardSingleChar {
                            1
                        } else {
                            usize::MAX
                        },
                    ));
                } else if !self.is_at_end() {
                    let (elt, el) = self.active_edit_line();
                    self.update_buff_pos(elt, Some(el.position() + 1));
                }
            }
            ReadlineCmd::ForwardCharPassive => {
                if !self.is_at_end() {
                    let (elt, el) = self.active_edit_line();
                    if elt == EditableLineTag::SearchField || !self.is_navigating_pager_contents() {
                        self.update_buff_pos(elt, Some(el.position() + 1));
                    }
                }
            }
            _ => unreachable!(
                "handle_readline_command passes only the character motion commands here"
            ),
        }
    }

    /// Handles the emacs-style `forward-word`, `forward-bigword`, `kill-word`, `kill-bigword` and
    /// `nextd-or-forward-word`: moves the cursor past the end of the word (or kills to there),
    /// or one character where it stands on a word's last character; at the autosuggestion they
    /// accept it to the end of the word. `nextd-or-forward-word` runs `nextd` on an empty
    /// command line.
    pub(super) fn forward_word_or_kill_word(&mut self, command: ReadlineCmd) {
        if command == ReadlineCmd::NextdOrForwardWordEmacs && self.command_line.is_empty() {
            self.eval_bind_cmd(L!("nextd"));
            self.schedule_prompt_repaint();
            return;
        }
        let (elt, el) = self.active_edit_line();
        let is_kill = matches!(
            command,
            ReadlineCmd::KillWordEmacs | ReadlineCmd::KillBigwordEmacs
        );
        let style = match command {
            ReadlineCmd::ForwardBigwordEmacs | ReadlineCmd::KillBigwordEmacs => {
                MoveWordStyle::Whitespace
            }
            _ => MoveWordStyle::Punctuation,
        };
        let is_at_word_end = el.position() + 1 < el.len() && {
            // TODO: this is a clone of word motion flavor implementations.
            let class = match style {
                MoveWordStyle::Punctuation => WordCharClass::from_char,
                MoveWordStyle::Whitespace => bigword_class,
                MoveWordStyle::PathComponents => unreachable!(
                    "the emacs-style forward word commands move by words or bigwords, never by \
                     path components"
                ),
            };
            let pos = el.position();
            let cur_class = class(el.at(pos));
            let next_class = class(el.at(pos + 1));
            !matches!(cur_class, WordCharClass::Blank | WordCharClass::Newline)
                && next_class != cur_class
        };

        // if at word end, forward/kill char, otherwise forward/kill word end
        if self.is_at_autosuggestion() {
            self.accept_autosuggestion(AutosuggestionPortion::PerMoveWordStyle {
                style,
                to_word_end: true,
            });
        } else if is_at_word_end {
            if is_kill {
                self.delete_char(/*backward*/ false);
            } else {
                let pos = el.position();
                self.update_buff_pos(elt, Some(pos + 1));
            }
        } else {
            self.data.move_word(
                elt,
                MoveWordDir::Right,
                is_kill,
                style,
                self.rls().last_cmd != Some(command),
                true,
            );
            if !is_kill {
                let el = self.edit_line(elt);
                let pos = el.position();
                if pos < el.len() {
                    self.update_buff_pos(elt, Some(pos + 1));
                }
            }
        }
    }

    /// Handles `backward-kill-word`, `backward-kill-bigword`, `backward-kill-path-component`,
    /// `kill-word-vi`, `kill-bigword-vi`, `kill-path-component`, `kill-inner-word`,
    /// `kill-inner-bigword`, `kill-a-word` and `kill-a-bigword`: kills the word, bigword or
    /// path component before or after the cursor, or the one around it (without or with the
    /// blanks beside it), joining the kill ring's last item when the same command killed it.
    pub(super) fn kill_word_or_path_component(&mut self, command: ReadlineCmd) {
        match command {
            ReadlineCmd::BackwardKillWord
            | ReadlineCmd::BackwardKillPathComponent
            | ReadlineCmd::BackwardKillBigword => {
                let style = match command {
                    ReadlineCmd::BackwardKillWord => MoveWordStyle::Punctuation,
                    ReadlineCmd::BackwardKillBigword => MoveWordStyle::Whitespace,
                    _ => MoveWordStyle::PathComponents,
                };
                // Is this the same killring item as the last kill?
                let newv = !matches!(
                    self.rls().last_cmd,
                    Some(
                        ReadlineCmd::BackwardKillWord
                            | ReadlineCmd::BackwardKillPathComponent
                            | ReadlineCmd::BackwardKillBigword
                    )
                );
                let elt = self.active_edit_line_tag();
                self.data.move_word(
                    elt,
                    MoveWordDir::Left,
                    /*erase=*/ true,
                    style,
                    newv,
                    /*to_word_end=*/ false,
                );
            }
            ReadlineCmd::KillWordVi
            | ReadlineCmd::KillBigwordVi
            | ReadlineCmd::KillPathComponent => {
                // The "bigword" functions differ only in that they move to the next whitespace, not
                // punctuation.
                let style = match command {
                    ReadlineCmd::KillWordVi => MoveWordStyle::Punctuation,
                    ReadlineCmd::KillBigwordVi => MoveWordStyle::Whitespace,
                    _ => MoveWordStyle::PathComponents,
                };
                self.data.move_word(
                    self.active_edit_line_tag(),
                    MoveWordDir::Right,
                    /*erase=*/ true,
                    style,
                    self.rls().last_cmd != Some(command),
                    /*to_word_end=*/ false,
                );
            }
            ReadlineCmd::KillInnerWord | ReadlineCmd::KillInnerBigWord => {
                let style = if command == ReadlineCmd::KillInnerBigWord {
                    MoveWordStyle::Whitespace
                } else {
                    MoveWordStyle::Punctuation
                };
                let elt = self.active_edit_line_tag();
                let newv = self.rls().last_cmd != Some(command);
                self.data.delete_inner_word(elt, style, newv);
            }
            ReadlineCmd::KillAWord | ReadlineCmd::KillABigWord => {
                let style = if command == ReadlineCmd::KillABigWord {
                    MoveWordStyle::Whitespace
                } else {
                    MoveWordStyle::Punctuation
                };
                let elt = self.active_edit_line_tag();
                let newv = self.rls().last_cmd != Some(command);
                self.data.delete_a_word(elt, style, newv);
            }
            _ => unreachable!("handle_editing_command passes only the word kill commands here"),
        }
    }

    /// Handles `backward-token`, `forward-token`, `backward-kill-token` and `kill-token`: moves
    /// the cursor to the start of the token before it or past the end of the token after it,
    /// or kills to there; at the autosuggestion, `forward-token` accepts it to the end of the
    /// next token.
    pub(super) fn move_or_kill_by_token(&mut self, command: ReadlineCmd) {
        match command {
            ReadlineCmd::BackwardKillToken => {
                let Some(new_position) = self.backward_token() else {
                    return;
                };

                let (elt, _el) = self.active_edit_line();
                if elt == EditableLineTag::Commandline {
                    self.suppress_autosuggestion = true;
                }

                let (elt, el) = self.active_edit_line();
                self.data.kill(
                    elt,
                    new_position..el.position(),
                    Kill::Prepend,
                    self.rls().last_cmd != Some(ReadlineCmd::BackwardKillToken),
                );
            }
            ReadlineCmd::BackwardToken => {
                let Some(new_position) = self.backward_token() else {
                    return;
                };
                let (elt, _el) = self.active_edit_line();
                self.update_buff_pos(elt, Some(new_position));
            }
            ReadlineCmd::KillToken => {
                let Some(new_position) = self.forward_token(false) else {
                    return;
                };

                let (elt, _el) = self.active_edit_line();
                if elt == EditableLineTag::Commandline {
                    self.suppress_autosuggestion = true;
                }

                let (elt, el) = self.active_edit_line();
                self.data.kill(
                    elt,
                    el.position()..new_position,
                    Kill::Append,
                    self.rls().last_cmd != Some(ReadlineCmd::KillToken),
                );
            }
            ReadlineCmd::ForwardToken => {
                if self.is_at_autosuggestion() {
                    let Some(new_position) = self.forward_token(true) else {
                        return;
                    };
                    let (_elt, el) = self.active_edit_line();
                    let search_string_range = range_of_line_at_cursor(el.text(), el.position());
                    self.accept_autosuggestion(AutosuggestionPortion::Count(
                        new_position - search_string_range.end,
                    ));
                } else if !self.is_at_end() {
                    let Some(new_position) = self.forward_token(false) else {
                        return;
                    };
                    let (elt, _el) = self.active_edit_line();
                    self.update_buff_pos(elt, Some(new_position));
                }
            }
            _ => unreachable!("handle_readline_command passes only the token commands here"),
        }
    }

    /// Handles `backward-word`, `backward-word-end`, `backward-bigword`, `backward-bigword-end`,
    /// `backward-path-component`, `prevd-or-backward-word`, `forward-word-vi`,
    /// `forward-bigword-vi`, `forward-word-end`, `forward-bigword-end` and
    /// `forward-path-component`: moves the cursor to the start or end of a word, bigword or path
    /// component before or after it; at the autosuggestion, the forward commands accept it
    /// to there. `prevd-or-backward-word` runs `prevd` on an empty command line.
    pub(super) fn move_by_word(&mut self, command: ReadlineCmd) {
        match command {
            ReadlineCmd::BackwardWord
            | ReadlineCmd::BackwardWordEnd
            | ReadlineCmd::BackwardPathComponent
            | ReadlineCmd::BackwardBigword
            | ReadlineCmd::BackwardBigwordEnd
            | ReadlineCmd::PrevdOrBackwardWord => {
                if command == ReadlineCmd::PrevdOrBackwardWord && self.command_line.is_empty() {
                    self.eval_bind_cmd(L!("prevd"));
                    self.schedule_prompt_repaint();
                    return;
                }
                let to_word_end = matches!(
                    command,
                    ReadlineCmd::BackwardWordEnd | ReadlineCmd::BackwardBigwordEnd
                );

                let style = match command {
                    ReadlineCmd::BackwardBigword | ReadlineCmd::BackwardBigwordEnd => {
                        MoveWordStyle::Whitespace
                    }
                    ReadlineCmd::BackwardPathComponent => MoveWordStyle::PathComponents,
                    _ => MoveWordStyle::Punctuation,
                };

                self.data.move_word(
                    self.active_edit_line_tag(),
                    MoveWordDir::Left,
                    /*erase=*/ false,
                    style,
                    false,
                    to_word_end,
                );
            }
            ReadlineCmd::ForwardWordVi
            | ReadlineCmd::ForwardBigwordVi
            | ReadlineCmd::ForwardWordEnd
            | ReadlineCmd::ForwardBigwordEnd
            | ReadlineCmd::ForwardPathComponent => {
                let style = match command {
                    ReadlineCmd::ForwardBigwordVi | ReadlineCmd::ForwardBigwordEnd => {
                        MoveWordStyle::Whitespace
                    }
                    ReadlineCmd::ForwardPathComponent => MoveWordStyle::PathComponents,
                    _ => MoveWordStyle::Punctuation,
                };
                let to_word_end = matches!(
                    command,
                    ReadlineCmd::ForwardWordEnd | ReadlineCmd::ForwardBigwordEnd
                );

                if self.is_at_autosuggestion() {
                    self.accept_autosuggestion(AutosuggestionPortion::PerMoveWordStyle {
                        style,
                        to_word_end,
                    });
                } else if !self.is_at_end() {
                    let (elt, _el) = self.active_edit_line();
                    self.move_word(
                        elt,
                        MoveWordDir::Right,
                        /*erase=*/ false,
                        style,
                        false,
                        to_word_end,
                    );
                }
            }
            _ => unreachable!("handle_readline_command passes only the word motion commands here"),
        }
    }

    /// Handles `transpose-chars` and `transpose-words`: swaps the character before the cursor
    /// with the one at it (the last two at the end of the line), or the token at or after the
    /// cursor with the one before it.
    pub(super) fn transpose_chars_or_words(&mut self, command: ReadlineCmd) {
        match command {
            ReadlineCmd::TransposeChars => {
                let (elt, el) = self.active_edit_line();
                if el.len() < 2 {
                    return;
                }

                // If the cursor is at the end, transpose the last two characters of the line.
                if el.position() == el.len() {
                    self.update_buff_pos(elt, Some(el.position() - 1));
                }

                // Drag the character before the cursor forward over the character at the cursor,
                // moving the cursor forward as well.
                let (elt, el) = self.active_edit_line();
                if el.position() > 0 {
                    let mut local_cmd = el.text().to_owned();
                    local_cmd
                        .as_char_slice_mut()
                        .swap(el.position(), el.position() - 1);
                    self.data
                        .set_command_line_and_position(elt, local_cmd, el.position() + 1);
                }
            }
            ReadlineCmd::TransposeWords => {
                let (elt, el) = self.active_edit_line();

                // If we are not in a token, look for one ahead.
                let buff_pos = el.position()
                    + el.text()[el.position()..]
                        .chars()
                        .take_while(|c| !c.is_alphanumeric())
                        .count();

                self.update_buff_pos(elt, Some(buff_pos));
                let (elt, el) = self.active_edit_line();
                let text = el.text();

                let (mut tok, mut prev_tok) = get_token_extent(text, el.position());

                // In case we didn't find a token at or after the cursor...
                if tok.start == el.len() {
                    // ...retry beginning from the previous token.
                    let pos = prev_tok.end;
                    (tok, prev_tok) = get_token_extent(text, pos);
                }

                // Make sure we have two tokens.
                if !prev_tok.is_empty() && !tok.is_empty() && tok.start > prev_tok.start {
                    let prev = &text[prev_tok.clone()];
                    let sep = &text[prev_tok.end..tok.start];
                    let trail = &text[tok.end..];

                    // Compose new command line with swapped tokens.
                    let mut new_text = text[..prev_tok.start].to_owned();
                    new_text.push_utfstr(&text[tok.clone()]);
                    new_text.push_utfstr(sep);
                    new_text.push_utfstr(prev);
                    new_text.push_utfstr(trail);
                    // Put cursor right after the second token.
                    self.set_command_line_and_position(elt, new_text, tok.end);
                }
            }
            _ => unreachable!(
                "handle_editing_command passes only transpose-chars and transpose-words here"
            ),
        }
    }

    /// Handles `togglecase-char` and `togglecase-selection`: turns the lower-case characters at
    /// the cursor or in the selection to upper case and all others to lower case, and leaves
    /// the cursor where it was.
    pub(super) fn toggle_case(&mut self, command: ReadlineCmd) {
        match command {
            ReadlineCmd::TogglecaseChar => {
                let (elt, el) = self.active_edit_line();
                let buff_pos = el.position();

                // Check that the cursor is on a character
                if buff_pos != el.len() {
                    let chr = el.text().as_char_slice()[buff_pos];

                    // Toggle the case of the current character
                    let make_uppercase = chr.is_lowercase();
                    let replacement = if make_uppercase {
                        WString::from_iter(chr.to_uppercase())
                    } else {
                        WString::from_iter(chr.to_lowercase())
                    };

                    self.replace_substring(elt, buff_pos..buff_pos + 1, replacement);

                    // Restore the buffer position since replace_substring moves
                    // the buffer position ahead of the replaced text.
                    self.update_buff_pos(elt, Some(buff_pos));
                }
            }
            ReadlineCmd::TogglecaseSelection => {
                let (elt, el) = self.active_edit_line();

                // Check that we have an active selection and get the bounds.
                if let Some(selection) = self.get_selection() {
                    let mut replacement = WString::new();

                    // Loop through the selected characters and toggle their case.
                    for pos in selection.clone() {
                        if pos >= el.len() {
                            break;
                        }
                        let chr = el.text().as_char_slice()[pos];

                        // Toggle the case of the current character.
                        let make_uppercase = chr.is_lowercase();
                        if make_uppercase {
                            replacement.extend(chr.to_uppercase());
                        } else {
                            replacement.extend(chr.to_lowercase());
                        }
                    }

                    let buff_pos = el.position();
                    self.replace_substring(elt, selection, replacement);

                    // Restore the buffer position since replace_substring moves
                    // the buffer position ahead of the replaced text.
                    self.update_buff_pos(elt, Some(buff_pos));
                }
            }
            _ => unreachable!(
                "handle_editing_command passes only togglecase-char and togglecase-selection here"
            ),
        }
    }

    /// Handles `upcase-selection` and `downcase-selection`: turns the selection to upper or
    /// lower case, and leaves the cursor at the same offset.
    pub(super) fn change_case_of_selection(&mut self, command: ReadlineCmd) {
        let (elt, el) = self.active_edit_line();

        // Check that we have an active selection and get the bounds.
        if let Some(selection) = self.get_selection() {
            let text = &el.text().as_char_slice()[selection.clone()];
            let replacement = if command == ReadlineCmd::UpcaseSelection {
                WString::from_iter(text.iter().flat_map(|c| c.to_uppercase()))
            } else {
                WString::from_iter(text.iter().flat_map(|c| c.to_lowercase()))
            };

            let buff_pos = el.position();
            self.replace_substring(elt, selection, replacement);

            // Restore the buffer position since replace_substring moves
            // the buffer position ahead of the replaced text.
            // Note: This does not take string length changes into account.
            // E.g.: When the cursor was at the right of the selection,
            // the selection contains U+1E9E LATIN CAPITAL LETTER SHARP S, which is uppercased
            // into 'SS', the cursor will stay at the same offset, but it will not be on the same
            // character as before.
            // The position calculations work on codepoints rather than graphemes, which can
            // result in additional issues.
            self.update_buff_pos(elt, Some(buff_pos));
        }
    }

    /// Handles `upcase-word`, `downcase-word` and `capitalize-word`: turns the rest of the word
    /// at the cursor to upper or lower case, or its first alphanumeric character to upper case
    /// and the others to lower case, and moves the cursor past it.
    pub(super) fn change_case_of_word(&mut self, command: ReadlineCmd) {
        let (elt, el) = self.active_edit_line();
        // For `capitalize-word`, whether a character has been capitalised so far.
        let mut capitalised_first = false;

        // We apply the operation from the current location to the end of the word.
        let mut pos = el.position();
        let init_pos = pos;
        self.move_word(
            elt,
            MoveWordDir::Right,
            false,
            MoveWordStyle::Punctuation,
            false,
            false,
        );
        let (elt, el) = self.active_edit_line();
        let mut replacement = WString::new();
        while pos
            < if self.cursor_selection_mode == CursorSelectionMode::Inclusive && self.is_at_end() {
                el.len()
            } else {
                el.position()
            }
        {
            let chr = el.text().as_char_slice()[pos];

            // We always change the case; this decides whether we go uppercase (true) or
            // lowercase (false).
            let make_uppercase = if command == ReadlineCmd::CapitaliseWord {
                !capitalised_first && chr.is_alphanumeric()
            } else {
                command == ReadlineCmd::UpcaseWord
            };

            // Apply the operation and then record what we did.
            if make_uppercase {
                replacement.extend(chr.to_uppercase());
            } else {
                replacement.extend(chr.to_lowercase());
            }
            capitalised_first = capitalised_first || make_uppercase;
            pos += 1;
        }
        self.replace_substring(elt, init_pos..pos, replacement);
        self.update_buff_pos(elt, None);
    }

    /// Handles `begin-selection`, `end-selection`, `swap-selection-start-stop` and
    /// `kill-selection`: starts the selection at the cursor, ends it, moves the cursor to its
    /// other end, or kills the selected text.
    pub(super) fn edit_selection(&mut self, command: ReadlineCmd) {
        match command {
            ReadlineCmd::BeginSelection => {
                let mut selection = SelectionData::default();
                let pos = self.command_line.position();
                selection.begin = pos;
                selection.start = pos;
                selection.stop =
                    pos + usize::from(self.cursor_selection_mode == CursorSelectionMode::Inclusive);
                self.selection = Some(selection);
            }
            ReadlineCmd::EndSelection => {
                self.selection = None;
            }
            ReadlineCmd::SwapSelectionStartStop => {
                let position = self.command_line.position();
                let Some(selection) = &mut self.selection else {
                    return;
                };
                let tmp = selection.begin;
                selection.begin = position;
                selection.start = position;
                self.update_buff_pos(self.active_edit_line_tag(), Some(tmp));
            }
            ReadlineCmd::KillSelection => {
                let newv = self.rls().last_cmd != Some(ReadlineCmd::KillSelection);
                if let Some(selection) = self.get_selection() {
                    self.kill(EditableLineTag::Commandline, selection, Kill::Append, newv);
                }
                if self.is_at_end() {
                    self.update_buff_pos(self.active_edit_line_tag(), None);
                }
            }
            _ => unreachable!("handle_editing_command passes only the selection commands here"),
        }
    }

    /// Handles `insert-line-over` and `insert-line-under`: inserts an empty line above or below
    /// the cursor's line, and puts the cursor on it.
    pub(super) fn insert_line_over_or_under(&mut self, command: ReadlineCmd) {
        match command {
            ReadlineCmd::InsertLineOver => {
                let elt = loop {
                    let (elt, el) = self.active_edit_line();
                    if el.position() == 0 || el.text().as_char_slice()[el.position() - 1] == '\n' {
                        break elt;
                    }
                    if !self.update_buff_pos(elt, Some(el.position() - 1)) {
                        break elt;
                    }
                };
                self.insert_char(elt, '\n');
                let (elt, el) = self.active_edit_line();
                self.update_buff_pos(elt, Some(el.position() - 1));
            }
            ReadlineCmd::InsertLineUnder => {
                let elt = loop {
                    let (elt, el) = self.active_edit_line();
                    if el.position() == el.len() || el.text().as_char_slice()[el.position()] == '\n'
                    {
                        break elt;
                    }
                    if !self.update_buff_pos(elt, Some(el.position() + 1)) {
                        break elt;
                    }
                };
                self.insert_char(elt, '\n');
            }
            _ => unreachable!(
                "handle_editing_command passes only insert-line-over and insert-line-under here"
            ),
        }
    }

    /// Handles `forward-jump`, `backward-jump`, `forward-jump-till`, `backward-jump-till`,
    /// `repeat-jump` and `repeat-jump-reverse`: moves the cursor to (or just before) the next
    /// or previous occurrence of the character the command reads, or repeats the last such jump
    /// in its own or the reverse direction, and sets the status to whether it found one.
    pub(super) fn jump_to_character(&mut self, command: ReadlineCmd) {
        match command {
            ReadlineCmd::ForwardJump
            | ReadlineCmd::BackwardJump
            | ReadlineCmd::ForwardJumpTill
            | ReadlineCmd::BackwardJumpTill => {
                let direction = match command {
                    ReadlineCmd::ForwardJump | ReadlineCmd::ForwardJumpTill => {
                        JumpDirection::Forward
                    }
                    _ => JumpDirection::Backward,
                };
                let precision = match command {
                    ReadlineCmd::ForwardJump | ReadlineCmd::BackwardJump => JumpPrecision::To,
                    _ => JumpPrecision::Till,
                };
                let (elt, _el) = self.active_edit_line();
                if let Some(target) = self.function_pop_arg() {
                    let success =
                        self.jump_and_remember_last_jump(direction, precision, elt, target, false);

                    self.input_data.function_set_status(success);
                }
            }
            ReadlineCmd::RepeatJump => {
                let (elt, _el) = self.active_edit_line();
                let mut success = false;

                if let Some(target) = self.last_jump_target {
                    success = self.data.jump_and_remember_last_jump(
                        self.data.last_jump_direction,
                        self.data.last_jump_precision,
                        elt,
                        target,
                        true,
                    );
                }

                self.input_data.function_set_status(success);
            }
            ReadlineCmd::ReverseRepeatJump => {
                let (elt, _el) = self.active_edit_line();
                let mut success = false;
                let original_dir = self.last_jump_direction;

                let dir = if self.last_jump_direction == JumpDirection::Forward {
                    JumpDirection::Backward
                } else {
                    JumpDirection::Forward
                };

                if let Some(last_target) = self.last_jump_target {
                    success = self.data.jump_and_remember_last_jump(
                        dir,
                        self.data.last_jump_precision,
                        elt,
                        last_target,
                        true,
                    );
                }

                self.last_jump_direction = original_dir;

                self.input_data.function_set_status(success);
            }
            _ => {
                unreachable!("handle_readline_command passes only the character jump commands here")
            }
        }
    }

    /// Handles `jump-to-matching-bracket` and `jump-till-matching-bracket`: moves the cursor to
    /// (or just before) the bracket that matches the one at the cursor (for the till form, also
    /// one beside it), or else forward to the next closing bracket, and sets the status to
    /// whether there was one.
    pub(super) fn jump_to_or_till_matching_bracket(&mut self, command: ReadlineCmd) {
        let (elt, _el) = self.active_edit_line();
        let el = self.edit_line(elt);
        let l_brackets = ['(', '[', '{'];
        let r_brackets = [')', ']', '}'];
        let cursor = el.position();
        let precision = if command == ReadlineCmd::JumpToMatchingBracket {
            JumpPrecision::To
        } else {
            JumpPrecision::Till
        };
        let jump_from_pos = match command {
            _ if l_brackets.contains(&el.at(cursor)) || r_brackets.contains(&el.at(cursor)) => {
                Some(cursor)
            }
            ReadlineCmd::JumpTillMatchingBracket
                if cursor > 0 && l_brackets.contains(&el.at(cursor - 1)) =>
            {
                Some(cursor - 1)
            }
            ReadlineCmd::JumpTillMatchingBracket
                if cursor < el.len() && r_brackets.contains(&el.at(cursor + 1)) =>
            {
                Some(cursor + 1)
            }
            _ => None,
        };
        let success = match jump_from_pos {
            Some(jump_from_pos) => {
                let (l_bracket, r_bracket) = match el.at(jump_from_pos) {
                    '(' | ')' => ('(', ')'),
                    '[' | ']' => ('[', ']'),
                    '{' | '}' => ('{', '}'),
                    _ => unreachable!(
                        "a jump starts only from a position whose character is one of the \
                         brackets"
                    ),
                };
                self.jump_to_matching_bracket(precision, elt, jump_from_pos, l_bracket, r_bracket)
            }
            // If we stand on non-bracket character, we prefer to jump forward
            None => self.jump(
                JumpDirection::Forward,
                precision,
                elt,
                r_brackets.to_vec(),
                false,
            ),
        };
        self.input_data.function_set_status(success);
    }

    /// Handles `undo`, `redo`, `begin-undo-group` and `end-undo-group`: undoes or redoes the
    /// last edit (flashing where there is none), or opens or closes a group of edits that one
    /// undo takes back together.
    pub(super) fn undo_redo_or_group(&mut self, command: ReadlineCmd) {
        match command {
            ReadlineCmd::Undo | ReadlineCmd::Redo => {
                let (elt, _el) = self.active_edit_line();
                let ok = if command == ReadlineCmd::Undo {
                    self.undo(elt)
                } else {
                    self.redo(elt)
                };
                if !ok {
                    self.flash(0..self.command_line.len());
                    return;
                }
                self.suppress_autosuggestion = false;
                if elt == EditableLineTag::Commandline {
                    self.clear_pager();
                }
                self.update_buff_pos(elt, None);
            }
            ReadlineCmd::BeginUndoGroup => {
                let (_elt, el) = self.active_edit_line_mut();
                el.begin_edit_group();
            }
            ReadlineCmd::EndUndoGroup => {
                let (_elt, el) = self.active_edit_line_mut();
                el.end_edit_group();
            }
            _ => unreachable!("handle_editing_command passes only the undo commands here"),
        }
    }

    /// Returns where the token before the cursor of the active line starts (the start of the
    /// token the cursor stands in, else of the one before it), or `None` at the start of the
    /// line; the token commands and the vi-mode bindings move or kill to there.
    pub(super) fn backward_token(&mut self) -> Option<usize> {
        let (_elt, el) = self.active_edit_line();
        let pos = el.position();
        if pos == 0 {
            return None;
        }

        let (tok, prev_tok) = get_token_extent(el.text(), el.position());

        // if we are at the start of a token, go back one
        let new_position = if tok.start == pos {
            if prev_tok.start == pos {
                let cmdsub = get_cmdsubst_extent(el.text(), prev_tok.start);
                cmdsub.start.saturating_sub(1)
            } else {
                prev_tok.start
            }
        } else {
            tok.start
        };

        Some(new_position)
    }

    /// Returns where the token after the cursor of the active line ends, or `None` at the end
    /// of the line; with `autosuggest`, the tokens are those of the command line with the
    /// autosuggestion. The token commands and the vi-mode bindings move, kill or accept the
    /// autosuggestion to there.
    ///
    /// # Panics
    ///
    /// Panics when `autosuggest` is set but the active line is not the command line, or the
    /// cursor's line has no autosuggestion.
    pub(super) fn forward_token(&self, autosuggest: bool) -> Option<usize> {
        let (elt, el) = self.active_edit_line();
        let pos = el.position();
        let buffer = if autosuggest {
            assert_eq!(elt, EditableLineTag::Commandline);
            assert!(self.is_at_line_with_autosuggestion());
            let autosuggestion = &self.autosuggestion;
            Cow::Owned(combine_command_and_autosuggestion(
                el.text(),
                autosuggestion.search_string_range.clone(),
                &autosuggestion.text,
            ))
        } else {
            Cow::Borrowed(el.text())
        };
        if pos == buffer.len() {
            return None;
        }

        let cmdsubst_range = get_cmdsubst_extent(&buffer, pos);
        for token in Tokenizer::new(
            &buffer[cmdsubst_range.clone()],
            TokFlags {
                accept_unfinished: true,
                ..Default::default()
            },
        ) {
            if token.type_ != TokenType::String {
                continue;
            }
            let tok_end = cmdsubst_range.start + token.end();
            if tok_end > pos {
                return Some(tok_end);
            }
        }
        Some(el.len())
    }
}

#[cfg(test)]
mod tests {
    //! The editing commands as `bind` documents them (`doc_src/cmds/bind.rst`,
    //! "Special input functions"), run through `handle_readline_command` on a
    //! reader whose command line is written with `^` at the cursor.

    use super::super::tests::{
        after, assert_edits, assert_kills, edited, line_and_cursor, run, type_text,
        with_cursor_marked, with_reader,
    };
    use super::super::{CursorEndMode, CursorSelectionMode, EditableLineTag};
    use crate::input::ReadlineCmd;
    use crate::kill::{kill_add, kill_entries};

    /// Verifies: REQ-SHELL-268. Technique: partition, boundary. Oracle: specification.
    ///
    /// `forward-char`, `backward-char`, `beginning-of-line` and `end-of-line`
    /// move the cursor as `bind` documents, and stop at the line's ends.
    #[test]
    fn character_and_line_motions_move_the_cursor_within_the_line() {
        assert_eq!(edited("ab^c", &[ReadlineCmd::BackwardChar]), "a^bc");
        assert_eq!(edited("^abc", &[ReadlineCmd::BackwardChar]), "^abc");
        assert_eq!(edited("a^bc", &[ReadlineCmd::ForwardChar]), "ab^c");
        assert_eq!(edited("abc^", &[ReadlineCmd::ForwardChar]), "abc^");
        assert_eq!(edited("ab^c", &[ReadlineCmd::BeginningOfLine]), "^abc");
        assert_eq!(edited("a^bc", &[ReadlineCmd::EndOfLine]), "abc^");
    }

    /// Verifies: REQ-SHELL-271, REQ-SHELL-267. Technique: partition. Oracle: specification.
    ///
    /// `kill-word` kills the next word onto the killring, and
    /// `backward-kill-word` the one before the cursor.
    #[test]
    fn word_kills_remove_the_word_and_put_it_on_the_killring() {
        let killed = |before: &str, command: ReadlineCmd| {
            with_reader(before, |reader| {
                reader.handle_readline_command(command);
                (
                    with_cursor_marked(reader),
                    kill_entries().first().map(ToString::to_string),
                )
            })
        };
        assert_eq!(
            killed("echo ^hello world", ReadlineCmd::KillWordEmacs),
            ("echo ^ world".to_owned(), Some("hello".to_owned()))
        );
        assert_eq!(
            killed("echo hello^", ReadlineCmd::BackwardKillWord),
            ("echo ^".to_owned(), Some("hello".to_owned()))
        );
    }

    mod motions {
        use super::{ReadlineCmd, assert_edits};

        /// Verifies: REQ-SHELL-268. Technique: partition, boundary. Oracle: specification.
        ///
        /// The passive and single-character motions move one character, and
        /// stop at the line's ends.
        #[test]
        fn passive_and_single_character_motions_move_one_character() {
            assert_edits(&[
                ("ab^c", &[ReadlineCmd::BackwardCharPassive], "a^bc"),
                ("^abc", &[ReadlineCmd::BackwardCharPassive], "^abc"),
                ("a^bc", &[ReadlineCmd::ForwardSingleChar], "ab^c"),
                ("abc^", &[ReadlineCmd::ForwardSingleChar], "abc^"),
                ("a^bc", &[ReadlineCmd::ForwardCharPassive], "ab^c"),
                ("abc^", &[ReadlineCmd::ForwardCharPassive], "abc^"),
            ]);
        }

        /// Verifies: REQ-SHELL-268. Technique: partition, boundary. Oracle: specification.
        ///
        /// On a command line of several lines, the line motions stop at the
        /// ends of the cursor's line and the buffer motions at the ends of the
        /// whole command line.
        #[test]
        fn line_and_buffer_motions_stop_at_their_own_edges() {
            assert_edits(&[
                ("ab\ncd^", &[ReadlineCmd::BeginningOfLine], "ab\n^cd"),
                ("^ab", &[ReadlineCmd::BeginningOfLine], "^ab"),
                ("a^b\ncd", &[ReadlineCmd::EndOfLine], "ab^\ncd"),
                ("abc^", &[ReadlineCmd::EndOfLine], "abc^"),
                ("ab\nc^d", &[ReadlineCmd::BeginningOfBuffer], "^ab\ncd"),
                ("a^b\ncd", &[ReadlineCmd::EndOfBuffer], "ab\ncd^"),
            ]);
        }

        /// Verifies: REQ-SHELL-268. Technique: partition, boundary. Oracle: specification.
        ///
        /// `up-line` and `down-line` move the cursor to the same column of the
        /// line above or below, to the end of a shorter one, and stay where
        /// there is no line in that direction.
        #[test]
        fn up_line_and_down_line_move_between_the_lines_of_a_command() {
            assert_edits(&[
                ("abc\nd^e", &[ReadlineCmd::UpLine], "a^bc\nde"),
                ("a^bc\nde", &[ReadlineCmd::DownLine], "abc\nd^e"),
                ("a^bc\nde", &[ReadlineCmd::UpLine], "a^bc\nde"),
                ("abc\nd^e", &[ReadlineCmd::DownLine], "abc\nd^e"),
                ("abc^\nd", &[ReadlineCmd::DownLine], "abc\nd^"),
            ]);
        }

        /// Verifies: REQ-SHELL-268. Technique: boundary. Oracle: invariant.
        ///
        /// Moving up out of an indented block keeps the cursor's column on the
        /// screen: one level of indentation is four columns the text does not
        /// hold.
        #[test]
        fn up_line_keeps_the_screen_column_across_indentation() {
            assert_edits(&[(
                "begin\ne^cho\nend",
                &[ReadlineCmd::UpLine],
                "begin^\necho\nend",
            )]);
        }
    }

    mod words {
        use super::{ReadlineCmd, after, assert_edits};

        /// Verifies: REQ-SHELL-269. Technique: partition, boundary. Oracle: specification.
        ///
        /// `forward-word` and `forward-bigword` stop after the end of the
        /// current word, a word ending at punctuation and a bigword at a blank.
        #[test]
        fn forward_word_stops_after_the_end_of_the_current_word() {
            assert_edits(&[
                ("^ab cd", &[ReadlineCmd::ForwardWordEmacs], "ab^ cd"),
                ("a^b cd", &[ReadlineCmd::ForwardWordEmacs], "ab^ cd"),
                ("ab^ cd", &[ReadlineCmd::ForwardWordEmacs], "ab cd^"),
                ("^a.b c", &[ReadlineCmd::ForwardWordEmacs], "a^.b c"),
                ("^a.b c", &[ReadlineCmd::ForwardBigwordEmacs], "a.b^ c"),
                ("ab^", &[ReadlineCmd::ForwardWordEmacs], "ab^"),
                ("ab^ cd", &[ReadlineCmd::NextdOrForwardWordEmacs], "ab cd^"),
            ]);
        }

        /// Verifies: REQ-SHELL-269. Technique: partition, boundary. Oracle: specification.
        ///
        /// `backward-word` and `backward-bigword` stop at the start of the
        /// previous word, as vim's `b` and `B` do.
        #[test]
        fn backward_word_stops_at_the_start_of_the_previous_word() {
            assert_edits(&[
                ("ab cd^", &[ReadlineCmd::BackwardWord], "ab ^cd"),
                ("ab ^cd", &[ReadlineCmd::BackwardWord], "^ab cd"),
                ("a.b ^c", &[ReadlineCmd::BackwardWord], "a.^b c"),
                ("a.b c^", &[ReadlineCmd::BackwardBigword], "a.b ^c"),
                ("a.b ^c", &[ReadlineCmd::BackwardBigword], "^a.b c"),
                ("^ab", &[ReadlineCmd::BackwardWord], "^ab"),
                ("ab cd^", &[ReadlineCmd::PrevdOrBackwardWord], "ab ^cd"),
            ]);
        }

        /// Verifies: REQ-SHELL-269. Technique: partition. Oracle: specification.
        ///
        /// The vi forms stop at the start of the next word (vim's `w`, `W`),
        /// the end forms at the end of the next word (`e`, `E`, and backward
        /// `ge`, `gE`).
        #[test]
        fn vi_and_end_word_motions_stop_where_vim_stops() {
            assert_edits(&[
                ("^ab cd", &[ReadlineCmd::ForwardWordVi], "ab ^cd"),
                ("^a.b cd", &[ReadlineCmd::ForwardBigwordVi], "a.b ^cd"),
                ("ab^", &[ReadlineCmd::ForwardWordVi], "ab^"),
                ("^ab cd", &[ReadlineCmd::ForwardWordEnd], "a^b cd"),
                ("a^b cd", &[ReadlineCmd::ForwardWordEnd], "ab c^d"),
                ("^a.b cd", &[ReadlineCmd::ForwardBigwordEnd], "a.^b cd"),
                ("ab c^d", &[ReadlineCmd::BackwardWordEnd], "a^b cd"),
                ("a.b c^d", &[ReadlineCmd::BackwardBigwordEnd], "a.^b cd"),
            ]);
        }

        /// Verifies: REQ-SHELL-269. Technique: partition. Oracle: specification.
        ///
        /// The path component motions stop at a slash, one of the characters
        /// that end a path component.
        #[test]
        fn path_component_motions_stop_at_a_slash() {
            assert_edits(&[
                (
                    "ls /usr/lo^cal",
                    &[ReadlineCmd::BackwardPathComponent],
                    "ls /usr/^local",
                ),
                (
                    "ls /^usr/local",
                    &[ReadlineCmd::ForwardPathComponent],
                    "ls /usr/^local",
                ),
            ]);
        }

        /// Verifies: REQ-SHELL-269. Technique: partition, boundary. Oracle: specification.
        ///
        /// `forward-token` and `backward-token` move by whole arguments, a
        /// quoted argument with a blank in it being one, and a command
        /// substitution's start counting as an argument's start.
        #[test]
        fn token_motions_move_by_whole_arguments() {
            assert_edits(&[
                (
                    "^echo 'a b' c",
                    &[ReadlineCmd::ForwardToken],
                    "echo^ 'a b' c",
                ),
                (
                    "echo^ 'a b' c",
                    &[ReadlineCmd::ForwardToken],
                    "echo 'a b'^ c",
                ),
                (
                    "echo 'a b' c^",
                    &[ReadlineCmd::ForwardToken],
                    "echo 'a b' c^",
                ),
                ("ab^ ", &[ReadlineCmd::ForwardToken], "ab ^"),
                (
                    "echo 'a b' c^",
                    &[ReadlineCmd::BackwardToken],
                    "echo 'a b' ^c",
                ),
                (
                    "echo 'a b' ^c",
                    &[ReadlineCmd::BackwardToken],
                    "echo ^'a b' c",
                ),
                (
                    "echo 'a^ b' c",
                    &[ReadlineCmd::BackwardToken],
                    "echo ^'a b' c",
                ),
                ("^echo", &[ReadlineCmd::BackwardToken], "^echo"),
                ("echo (^ls)", &[ReadlineCmd::BackwardToken], "echo ^(ls)"),
            ]);
        }

        /// Verifies: REQ-SHELL-269. Technique: boundary. Oracle: invariant.
        ///
        /// On an empty command line, `prevd-or-backward-word` and
        /// `nextd-or-forward-word` move through the directory history instead,
        /// and leave the command line empty.
        #[test]
        fn directory_history_words_leave_an_empty_line_empty() {
            assert_eq!(after("^", &[ReadlineCmd::PrevdOrBackwardWord]), "^");
            assert_eq!(after("^", &[ReadlineCmd::NextdOrForwardWordEmacs]), "^");
        }
    }

    mod deletion {
        use super::{
            EditableLineTag, ReadlineCmd, assert_edits, run, with_cursor_marked, with_reader,
        };
        use crate::env::Statuses;

        /// Verifies: REQ-SHELL-270. Technique: partition, boundary. Oracle: specification.
        ///
        /// `delete-char` and `delete-or-exit` delete the character right of
        /// the cursor, `backward-delete-char` the one left of it, and none
        /// deletes past the line's ends.
        #[test]
        fn delete_commands_delete_one_character_beside_the_cursor() {
            assert_edits(&[
                ("a^bc", &[ReadlineCmd::DeleteChar], "a^c"),
                ("abc^", &[ReadlineCmd::DeleteChar], "abc^"),
                ("ab^c", &[ReadlineCmd::BackwardDeleteChar], "a^c"),
                ("^abc", &[ReadlineCmd::BackwardDeleteChar], "^abc"),
                ("a^bc", &[ReadlineCmd::DeleteOrExit], "a^c"),
                ("abc^", &[ReadlineCmd::DeleteOrExit], "abc^"),
            ]);
        }

        /// Verifies: REQ-SHELL-270. Technique: boundary. Oracle: invariant.
        ///
        /// A letter with a combining accent is one character on the screen,
        /// and `backward-delete-char` deletes it whole.
        #[test]
        fn backward_delete_char_deletes_a_combining_sequence_whole() {
            assert_edits(&[
                ("xe\u{301}^", &[ReadlineCmd::BackwardDeleteChar], "x^"),
                ("e\u{301}^", &[ReadlineCmd::BackwardDeleteChar], "^"),
            ]);
        }

        /// Verifies: REQ-SHELL-270. Technique: decision-table. Oracle: specification.
        ///
        /// `delete-or-exit` ends the reader with status 0 on an empty command
        /// line only, and `exit` ends it on any.
        #[test]
        fn delete_or_exit_exits_only_on_an_empty_command_line() {
            let exits = |before: &str, command: ReadlineCmd| {
                with_reader(before, |reader| {
                    reader.parser.set_last_statuses(Statuses::just(7));
                    run(reader, &[command]);
                    (reader.exit_loop_requested, reader.parser.last_status())
                })
            };
            assert_eq!(exits("^", ReadlineCmd::DeleteOrExit), (true, 0));
            assert_eq!(exits("ab^", ReadlineCmd::DeleteOrExit), (false, 7));
            assert_eq!(exits("a^b", ReadlineCmd::Exit), (true, 0));
            let line = with_reader("ab^", |reader| {
                run(reader, &[ReadlineCmd::Exit]);
                reader
                    .edit_line(EditableLineTag::Commandline)
                    .text()
                    .to_string()
            });
            assert_eq!(line, "ab");
            let shown_after = with_reader("^", |reader| {
                run(reader, &[ReadlineCmd::DeleteOrExit]);
                with_cursor_marked(reader)
            });
            assert_eq!(shown_after, "^");
        }
    }

    mod kills {
        use super::{
            ReadlineCmd, after, assert_kills, kill_entries, line_and_cursor, run, with_reader,
        };

        /// Verifies: REQ-SHELL-271, REQ-SHELL-267. Technique: partition, boundary. Oracle: specification.
        ///
        /// The line kills remove the span `bind` documents and put it on the
        /// killring: to the line's end (or the newline there), from its start,
        /// the whole line with its newline, and the line without it.
        #[test]
        fn line_kills_remove_their_span_onto_the_killring() {
            assert_kills(&[
                ("ab^cd\nef", &[ReadlineCmd::KillLine], "ab^\nef", "cd"),
                ("ab^\nef", &[ReadlineCmd::KillLine], "ab^ef", "\n"),
                (
                    "ab\ncd^ef",
                    &[ReadlineCmd::BackwardKillLine],
                    "ab\n^ef",
                    "cd",
                ),
                ("abc^", &[ReadlineCmd::BackwardKillLine], "^", "abc"),
                (
                    "ab\nc^d\nef",
                    &[ReadlineCmd::KillWholeLine],
                    "ab\n^ef",
                    "cd\n",
                ),
                ("ab\nc^d", &[ReadlineCmd::KillWholeLine], "ab^", "\ncd"),
                ("a^b", &[ReadlineCmd::KillWholeLine], "^", "ab"),
                (
                    "ab\nc^d\nef",
                    &[ReadlineCmd::KillInnerLine],
                    "ab\n^\nef",
                    "cd",
                ),
            ]);
        }

        /// Verifies: REQ-SHELL-271. Technique: boundary. Oracle: specification.
        ///
        /// Where the span is empty a line kill leaves the command line as it
        /// was.
        #[test]
        fn line_kills_of_an_empty_span_change_nothing() {
            for (before, command) in [
                ("ab^", ReadlineCmd::KillLine),
                ("^ab", ReadlineCmd::BackwardKillLine),
                ("ab\n^\ncd", ReadlineCmd::KillInnerLine),
                ("^", ReadlineCmd::KillWholeLine),
            ] {
                assert_eq!(after(before, &[command]), before, "{command:?}");
            }
        }

        /// Verifies: REQ-SHELL-271, REQ-SHELL-267. Technique: partition. Oracle: specification.
        ///
        /// The word and bigword kills remove the word `bind` documents
        /// (vim's `dw`, `dW`, `diw`, `diW`, `daw`, `daW` for the vi forms) and
        /// put it on the killring.
        #[test]
        fn word_kills_remove_the_word_their_vim_motion_names() {
            assert_kills(&[
                ("^a.b c", &[ReadlineCmd::KillBigwordEmacs], "^ c", "a.b"),
                ("x a.b^", &[ReadlineCmd::BackwardKillBigword], "x ^", "a.b"),
                ("^ab cd", &[ReadlineCmd::KillWordVi], "^cd", "ab "),
                ("^a.b cd", &[ReadlineCmd::KillBigwordVi], "^cd", "a.b "),
                ("x a^b y", &[ReadlineCmd::KillInnerWord], "x ^ y", "ab"),
                ("^ab cd", &[ReadlineCmd::KillInnerWord], "^ cd", "ab"),
                ("ab ^  cd", &[ReadlineCmd::KillInnerWord], "ab^cd", "   "),
                ("x a.^b y", &[ReadlineCmd::KillInnerBigWord], "x ^ y", "a.b"),
                ("x a^b y", &[ReadlineCmd::KillAWord], "x ^y", "ab "),
                ("x a^b", &[ReadlineCmd::KillAWord], "x^", " ab"),
                ("a^b", &[ReadlineCmd::KillAWord], "^", "ab"),
                ("ab ^ cd ef", &[ReadlineCmd::KillAWord], "ab^ ef", "  cd"),
                ("x a.^b y", &[ReadlineCmd::KillABigWord], "x ^y", "a.b "),
            ]);
        }

        /// Verifies: REQ-SHELL-271. Technique: boundary. Oracle: specification.
        ///
        /// At the end of the command line there is no word under the cursor,
        /// and the inner and around word kills change nothing.
        #[test]
        fn inner_and_around_word_kills_at_the_end_change_nothing() {
            for command in [ReadlineCmd::KillInnerWord, ReadlineCmd::KillAWord] {
                assert_eq!(after("ab^", &[command]), "ab^", "{command:?}");
            }
        }

        /// Verifies: REQ-SHELL-271, REQ-SHELL-267. Technique: partition. Oracle: specification.
        ///
        /// The token kills remove a whole argument, quotes and all, and the
        /// path component kills one path component.
        #[test]
        fn token_and_path_kills_remove_an_argument_or_a_component() {
            assert_kills(&[
                (
                    "echo ^'a b' c",
                    &[ReadlineCmd::KillToken],
                    "echo ^ c",
                    "'a b'",
                ),
                (
                    "echo 'a b'^ c",
                    &[ReadlineCmd::BackwardKillToken],
                    "echo ^ c",
                    "'a b'",
                ),
                (
                    "ls /usr/local^",
                    &[ReadlineCmd::BackwardKillPathComponent],
                    "ls /usr/^",
                    "local",
                ),
            ]);
        }

        /// Verifies: REQ-SHELL-271, REQ-SHELL-269. Technique: partition. Oracle: relation.
        ///
        /// A path component kill kills exactly the text the path component
        /// motion of its direction moves the cursor over (`bind` names the
        /// span of both "one path component").
        #[test]
        fn path_component_kills_remove_what_the_motions_move_over() {
            for (before, motion, kill) in [
                (
                    "ls ^usr/local",
                    ReadlineCmd::ForwardPathComponent,
                    ReadlineCmd::KillPathComponent,
                ),
                (
                    "ls /u^sr/local",
                    ReadlineCmd::ForwardPathComponent,
                    ReadlineCmd::KillPathComponent,
                ),
                (
                    "ls /usr/lo^cal",
                    ReadlineCmd::BackwardPathComponent,
                    ReadlineCmd::BackwardKillPathComponent,
                ),
                (
                    "ls /usr/^local",
                    ReadlineCmd::BackwardPathComponent,
                    ReadlineCmd::BackwardKillPathComponent,
                ),
            ] {
                let (text, from) = line_and_cursor(before);
                let to = with_reader(before, |reader| {
                    run(reader, &[motion]);
                    reader.command_line.position()
                });
                let span = from.min(to)..from.max(to);
                let mut expected_line = text[..span.start].to_owned();
                expected_line.push_utfstr(&text[span.end..]);
                let outcome = with_reader(before, |reader| {
                    run(reader, &[kill]);
                    (
                        reader.command_line.text().to_owned(),
                        kill_entries().first().cloned(),
                    )
                });
                assert_ne!(from, to, "{before:?} {motion:?}");
                assert_eq!(
                    outcome,
                    (expected_line, Some(text[span].to_owned())),
                    "{before:?} {kill:?}"
                );
            }
        }

        /// Verifies: REQ-SHELL-271. Technique: boundary. Oracle: specification.
        ///
        /// The token kills change nothing where there is no argument in their
        /// direction.
        #[test]
        fn token_kills_without_an_argument_change_nothing() {
            assert_eq!(after("^ab", &[ReadlineCmd::BackwardKillToken]), "^ab");
            assert_eq!(after("ab^", &[ReadlineCmd::KillToken]), "ab^");
        }

        /// Verifies: REQ-SHELL-271, REQ-SHELL-267. Technique: state-transition. Oracle: specification.
        ///
        /// The same kill twice in a row joins one killring entry, in the order
        /// of the text, and a motion between two kills starts a new entry.
        #[test]
        fn consecutive_kills_join_one_killring_entry() {
            assert_kills(&[
                (
                    "^ab cd ef",
                    &[ReadlineCmd::KillWordEmacs, ReadlineCmd::KillWordEmacs],
                    "^ ef",
                    "ab cd",
                ),
                (
                    "ab cd ef^",
                    &[ReadlineCmd::BackwardKillWord, ReadlineCmd::BackwardKillWord],
                    "ab ^",
                    "cd ef",
                ),
                (
                    "^ab\ncd",
                    &[ReadlineCmd::KillLine, ReadlineCmd::KillLine],
                    "^cd",
                    "ab\n",
                ),
                (
                    "^ab\ncd\nef",
                    &[ReadlineCmd::KillWholeLine, ReadlineCmd::KillWholeLine],
                    "^ef",
                    "ab\ncd\n",
                ),
                (
                    "echo ^a b",
                    &[ReadlineCmd::KillToken, ReadlineCmd::KillToken],
                    "echo ^",
                    "a b",
                ),
                (
                    "echo a b^",
                    &[
                        ReadlineCmd::BackwardKillToken,
                        ReadlineCmd::BackwardKillToken,
                    ],
                    "echo ^",
                    "a b",
                ),
                (
                    "^ab cd ef",
                    &[ReadlineCmd::KillWordVi, ReadlineCmd::KillWordVi],
                    "^ef",
                    "ab cd ",
                ),
                (
                    "^ab cd",
                    &[
                        ReadlineCmd::KillWordEmacs,
                        ReadlineCmd::ForwardChar,
                        ReadlineCmd::KillWordEmacs,
                    ],
                    " ^",
                    "cd",
                ),
            ]);
        }
    }

    mod killring {
        use super::{
            CursorEndMode, ReadlineCmd, kill_add, kill_entries, run, with_cursor_marked,
            with_reader,
        };
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-267. Technique: state-transition. Oracle: specification.
        ///
        /// `yank` inserts the killring's newest entry at the cursor, and
        /// `yank-pop` right after it replaces the yanked text by the next
        /// entry, which becomes the newest.
        #[test]
        fn yank_pop_replaces_the_yanked_text_with_the_older_entry() {
            let (yanked, popped, newest) = with_reader("x^y", |reader| {
                kill_add(L!("older").to_owned());
                kill_add(L!("newer").to_owned());
                run(reader, &[ReadlineCmd::Yank]);
                let yanked = with_cursor_marked(reader);
                run(reader, &[ReadlineCmd::YankPop]);
                (
                    yanked,
                    with_cursor_marked(reader),
                    kill_entries().first().map(ToString::to_string),
                )
            });
            assert_eq!(yanked, "xnewer^y");
            assert_eq!(popped, "xolder^y");
            assert_eq!(newest.as_deref(), Some("older"));
        }

        /// Verifies: REQ-SHELL-267. Technique: state-transition. Oracle: specification.
        ///
        /// `yank-pop` that does not follow a yank changes nothing.
        #[test]
        fn yank_pop_without_a_yank_before_it_changes_nothing() {
            let shown_after = with_reader("x^y", |reader| {
                kill_add(L!("entry").to_owned());
                run(reader, &[ReadlineCmd::YankPop]);
                let alone = with_cursor_marked(reader);
                run(
                    reader,
                    &[
                        ReadlineCmd::Yank,
                        ReadlineCmd::BackwardChar,
                        ReadlineCmd::YankPop,
                    ],
                );
                (alone, with_cursor_marked(reader))
            });
            assert_eq!(shown_after, ("x^y".to_owned(), "xentr^yy".to_owned()));
        }

        /// Verifies: REQ-SHELL-267. Technique: boundary. Oracle: invariant.
        ///
        /// Where the cursor stands on a character (vi's normal mode), `yank`
        /// leaves it on the last yanked character, and `yank-pop` still
        /// replaces exactly the yanked text.
        #[test]
        fn yank_with_the_cursor_on_a_character_ends_on_the_yanked_text() {
            let (yanked, popped) = with_reader("^x", |reader| {
                reader.cursor_end_mode = CursorEndMode::Inclusive;
                kill_add(L!("one").to_owned());
                kill_add(L!("two").to_owned());
                run(reader, &[ReadlineCmd::Yank]);
                let yanked = with_cursor_marked(reader);
                run(reader, &[ReadlineCmd::YankPop]);
                (yanked, reader.command_line.text().to_string())
            });
            assert_eq!(yanked, "tw^ox");
            assert_eq!(popped, "onex");
        }
    }

    mod undo {
        use super::{
            EditableLineTag, ReadlineCmd, after, run, type_text, with_cursor_marked, with_reader,
        };
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-266. Technique: state-transition. Oracle: relation.
        ///
        /// `undo` after typing gives the command line back as it was, and
        /// `redo` applies the typing again; a run of characters typed without
        /// a space is one edit.
        #[test]
        fn undo_takes_back_typing_and_redo_applies_it_again() {
            let states = with_reader("echo ^", |reader| {
                type_text(reader, "ab");
                run(reader, &[ReadlineCmd::Undo]);
                let undone = with_cursor_marked(reader);
                run(reader, &[ReadlineCmd::Redo]);
                (undone, with_cursor_marked(reader))
            });
            assert_eq!(states, ("echo ^".to_owned(), "echo ab^".to_owned()));
        }

        /// Verifies: REQ-SHELL-266. Technique: state-transition. Oracle: specification.
        ///
        /// A space starts a new run of typed characters: `undo` takes back
        /// the space and the word typed after it, and leaves the word before.
        #[test]
        fn undo_after_a_space_takes_back_only_the_space_and_the_last_word() {
            let undone = with_reader("^", |reader| {
                type_text(reader, "ab cd");
                run(reader, &[ReadlineCmd::Undo]);
                with_cursor_marked(reader)
            });
            assert_eq!(undone, "ab^");
        }

        /// Verifies: REQ-SHELL-266. Technique: state-transition. Oracle: relation.
        ///
        /// `undo` after a kill gives the killed text back, and `redo` kills it
        /// again.
        #[test]
        fn undo_after_a_kill_gives_the_killed_text_back() {
            assert_eq!(
                after(
                    "echo ^hello",
                    &[ReadlineCmd::KillWordEmacs, ReadlineCmd::Undo]
                ),
                "echo ^hello"
            );
            assert_eq!(
                after(
                    "echo ^hello",
                    &[
                        ReadlineCmd::KillWordEmacs,
                        ReadlineCmd::Undo,
                        ReadlineCmd::Redo
                    ]
                ),
                "echo ^"
            );
        }

        /// Verifies: REQ-SHELL-266. Technique: boundary. Oracle: invariant.
        ///
        /// With nothing to redo, or nothing to undo on a reader that has had no
        /// edit, the command line stays as it is.
        #[test]
        fn undo_and_redo_with_nothing_to_take_back_change_nothing() {
            assert_eq!(after("ab^c", &[ReadlineCmd::Redo]), "ab^c");
            assert_eq!(after("^", &[ReadlineCmd::Undo]), "^");
        }

        /// Verifies: REQ-SHELL-266. Technique: state-transition. Oracle: relation.
        ///
        /// The edits between `begin-undo-group` and `end-undo-group` are one
        /// edit: one `undo` takes them all back.
        #[test]
        fn one_undo_takes_back_a_whole_undo_group() {
            assert_eq!(
                after(
                    "^ab cd ef",
                    &[
                        ReadlineCmd::BeginUndoGroup,
                        ReadlineCmd::KillWordEmacs,
                        ReadlineCmd::DeleteChar,
                        ReadlineCmd::KillWordEmacs,
                        ReadlineCmd::EndUndoGroup,
                        ReadlineCmd::Undo,
                    ]
                ),
                "^ab cd ef"
            );
        }

        /// Verifies: REQ-SHELL-266. Technique: state-transition. Oracle: relation.
        ///
        /// `cancel` right after a completion inserted the only match takes the
        /// insertion back, and after any other command leaves the line.
        #[test]
        fn cancel_takes_back_a_completion_inserted_just_before() {
            use super::super::super::CompletionAction;
            let cancelled = |last_cmd: ReadlineCmd| {
                with_reader("ec^", |reader| {
                    reader.insert_string(EditableLineTag::Commandline, L!("ho").to_owned());
                    reader.rls_mut().completion_action = Some(CompletionAction::InsertedUnique);
                    reader.rls_mut().last_cmd = Some(last_cmd);
                    reader.handle_readline_command(ReadlineCmd::Cancel);
                    with_cursor_marked(reader)
                })
            };
            assert_eq!(cancelled(ReadlineCmd::Complete), "ec^");
            assert_eq!(cancelled(ReadlineCmd::BackwardChar), "echo^");
        }
    }

    mod case_and_transpose {
        use super::{ReadlineCmd, assert_edits};

        /// Verifies: REQ-SHELL-272. Technique: partition. Oracle: specification.
        ///
        /// `upcase-word`, `downcase-word` and `capitalize-word` change the case
        /// of the word from the cursor on and move the cursor past it.
        #[test]
        fn word_case_commands_change_the_rest_of_the_word() {
            assert_edits(&[
                ("^ab cd", &[ReadlineCmd::UpcaseWord], "AB ^cd"),
                ("a^bc de", &[ReadlineCmd::UpcaseWord], "aBC ^de"),
                ("^AB cd", &[ReadlineCmd::DowncaseWord], "ab ^cd"),
                ("^hELLO x", &[ReadlineCmd::CapitaliseWord], "Hello ^x"),
            ]);
        }

        /// Verifies: REQ-SHELL-272. Technique: partition, boundary. Oracle: specification.
        ///
        /// `togglecase-char` toggles the case of the character under the
        /// cursor and leaves the cursor; at the end there is none to toggle.
        #[test]
        fn togglecase_char_toggles_the_character_under_the_cursor() {
            assert_edits(&[
                ("^aB", &[ReadlineCmd::TogglecaseChar], "^AB"),
                ("a^B", &[ReadlineCmd::TogglecaseChar], "a^b"),
                ("^1", &[ReadlineCmd::TogglecaseChar], "^1"),
                ("aB^", &[ReadlineCmd::TogglecaseChar], "aB^"),
            ]);
        }

        /// Verifies: REQ-SHELL-272, REQ-SHELL-273. Technique: partition, boundary. Oracle: specification.
        ///
        /// `togglecase-selection`, `upcase-selection` and `downcase-selection`
        /// change the case of the selected text only, and do nothing without a
        /// selection.
        #[test]
        fn selection_case_commands_change_only_the_selection() {
            let select_two = [
                ReadlineCmd::BeginSelection,
                ReadlineCmd::ForwardChar,
                ReadlineCmd::ForwardChar,
            ];
            let with = |last: ReadlineCmd| -> Vec<ReadlineCmd> {
                select_two.iter().copied().chain([last]).collect()
            };
            assert_edits(&[
                (
                    "^aBc",
                    with(ReadlineCmd::TogglecaseSelection).as_slice(),
                    "Ab^c",
                ),
                (
                    "^abc",
                    with(ReadlineCmd::UpcaseSelection).as_slice(),
                    "AB^c",
                ),
                (
                    "^ABC",
                    with(ReadlineCmd::DowncaseSelection).as_slice(),
                    "ab^C",
                ),
                ("^ab", &[ReadlineCmd::TogglecaseSelection], "^ab"),
                ("^ab", &[ReadlineCmd::UpcaseSelection], "^ab"),
            ]);
        }

        /// Verifies: REQ-SHELL-272. Technique: partition, boundary. Oracle: specification.
        ///
        /// `transpose-chars` swaps the character under the cursor with the
        /// previous one (the last two at the end) and moves past them;
        /// `transpose-words` swaps the word at or after the cursor with the one
        /// before it.
        #[test]
        fn transpose_commands_swap_characters_and_words() {
            assert_edits(&[
                ("ab^c", &[ReadlineCmd::TransposeChars], "acb^"),
                ("abc^", &[ReadlineCmd::TransposeChars], "acb^"),
                ("^ab", &[ReadlineCmd::TransposeChars], "^ab"),
                ("a^", &[ReadlineCmd::TransposeChars], "a^"),
                ("ab cd^", &[ReadlineCmd::TransposeWords], "cd ab^"),
                ("ab ^cd ef", &[ReadlineCmd::TransposeWords], "cd ab^ ef"),
                ("ab^ cd", &[ReadlineCmd::TransposeWords], "cd ab^"),
                ("ab cd ^", &[ReadlineCmd::TransposeWords], "cd ab^ "),
                ("a^b", &[ReadlineCmd::TransposeWords], "a^b"),
            ]);
        }
    }

    mod selection {
        use super::{
            CursorSelectionMode, ReadlineCmd, assert_kills, run, with_cursor_marked, with_reader,
        };

        /// Verifies: REQ-SHELL-273. Technique: state-transition. Oracle: specification.
        ///
        /// The selection grows with every motion from where it began, in
        /// either direction, and `kill-selection` kills exactly it; after
        /// `swap-selection-start-stop` the cursor is at the other end and the
        /// selection the same.
        #[test]
        fn kill_selection_kills_exactly_the_selected_text() {
            assert_kills(&[
                (
                    "a^bcd",
                    &[
                        ReadlineCmd::BeginSelection,
                        ReadlineCmd::ForwardChar,
                        ReadlineCmd::ForwardChar,
                        ReadlineCmd::KillSelection,
                    ],
                    "a^d",
                    "bc",
                ),
                (
                    "abc^d",
                    &[
                        ReadlineCmd::BeginSelection,
                        ReadlineCmd::BackwardChar,
                        ReadlineCmd::BackwardChar,
                        ReadlineCmd::KillSelection,
                    ],
                    "a^d",
                    "bc",
                ),
                (
                    "a^bcd",
                    &[
                        ReadlineCmd::BeginSelection,
                        ReadlineCmd::ForwardChar,
                        ReadlineCmd::ForwardChar,
                        ReadlineCmd::SwapSelectionStartStop,
                        ReadlineCmd::KillSelection,
                    ],
                    "a^d",
                    "bc",
                ),
                (
                    "ab^",
                    &[
                        ReadlineCmd::BeginSelection,
                        ReadlineCmd::BackwardChar,
                        ReadlineCmd::BackwardChar,
                        ReadlineCmd::KillSelection,
                    ],
                    "^",
                    "ab",
                ),
            ]);
        }

        /// Verifies: REQ-SHELL-273. Technique: state-transition. Oracle: specification.
        ///
        /// `swap-selection-start-stop` moves the cursor to the selection's other
        /// end, and without a selection does nothing; after `end-selection`
        /// there is nothing to kill.
        #[test]
        fn swap_selection_start_stop_moves_to_the_other_end() {
            let states = with_reader("a^bcd", |reader| {
                run(reader, &[ReadlineCmd::SwapSelectionStartStop]);
                let without = with_cursor_marked(reader);
                run(
                    reader,
                    &[
                        ReadlineCmd::BeginSelection,
                        ReadlineCmd::ForwardChar,
                        ReadlineCmd::ForwardChar,
                        ReadlineCmd::SwapSelectionStartStop,
                    ],
                );
                let swapped = with_cursor_marked(reader);
                run(
                    reader,
                    &[ReadlineCmd::EndSelection, ReadlineCmd::KillSelection],
                );
                (without, swapped, with_cursor_marked(reader))
            });
            assert_eq!(
                states,
                ("a^bcd".to_owned(), "a^bcd".to_owned(), "a^bcd".to_owned())
            );
        }

        /// Verifies: REQ-SHELL-273. Technique: boundary. Oracle: invariant.
        ///
        /// Where the selection takes in the character under the cursor (vi's
        /// visual mode), it reaches from where it began to the cursor's
        /// character inclusive.
        #[test]
        fn an_inclusive_selection_takes_in_the_character_under_the_cursor() {
            let killed = with_reader("a^bcd", |reader| {
                reader.cursor_selection_mode = CursorSelectionMode::Inclusive;
                run(
                    reader,
                    &[
                        ReadlineCmd::BeginSelection,
                        ReadlineCmd::ForwardChar,
                        ReadlineCmd::KillSelection,
                    ],
                );
                with_cursor_marked(reader)
            });
            assert_eq!(killed, "a^d");
        }
    }

    mod jumps {
        use super::{ReadlineCmd, with_cursor_marked, with_reader};

        /// A jump command with the character it reads, if any.
        type Step = (ReadlineCmd, Option<char>);

        /// Runs `steps` on a reader whose command line is `before`, each
        /// command with the character it reads, if any, and gives the line
        /// after them and the status the last one set.
        fn jumped(before: &str, steps: &[Step]) -> (String, bool) {
            with_reader(before, |reader| {
                for &(command, target) in steps {
                    reader.input_data.input_function_args.extend(target);
                    reader.handle_readline_command(command);
                }
                (
                    with_cursor_marked(reader),
                    reader.input_data.function_status,
                )
            })
        }

        /// Asserts every case: the line before, the steps, the line after and
        /// the status.
        fn assert_jumps(cases: &[(&str, &[Step], &str, bool)]) {
            for &(before, steps, expected, status) in cases {
                assert_eq!(
                    jumped(before, steps),
                    (expected.to_owned(), status),
                    "{before:?} after {steps:?}"
                );
            }
        }

        /// Verifies: REQ-SHELL-274. Technique: partition, boundary. Oracle: specification.
        ///
        /// The jumps move to the next occurrence of the character in their
        /// direction, the till forms to just before it, and stay with a false
        /// status where there is none.
        #[test]
        fn jumps_move_to_or_before_the_next_occurrence() {
            assert_jumps(&[
                (
                    "^abcabc",
                    &[(ReadlineCmd::ForwardJump, Some('c'))],
                    "ab^cabc",
                    true,
                ),
                (
                    "abcab^c",
                    &[(ReadlineCmd::BackwardJump, Some('a'))],
                    "abc^abc",
                    true,
                ),
                (
                    "^abcabc",
                    &[(ReadlineCmd::ForwardJumpTill, Some('c'))],
                    "a^bcabc",
                    true,
                ),
                (
                    "abcab^c",
                    &[(ReadlineCmd::BackwardJumpTill, Some('a'))],
                    "abca^bc",
                    true,
                ),
                (
                    "^abc",
                    &[(ReadlineCmd::ForwardJump, Some('z'))],
                    "^abc",
                    false,
                ),
                (
                    "ab^c",
                    &[(ReadlineCmd::BackwardJump, Some('z'))],
                    "ab^c",
                    false,
                ),
            ]);
        }

        /// Verifies: REQ-SHELL-274. Technique: state-transition. Oracle: specification.
        ///
        /// `repeat-jump` repeats the last jump in its direction, a till jump
        /// moving on past the occurrence it stands before (and leaving the
        /// cursor where it is on an empty line), and
        /// `repeat-jump-reverse` repeats it the other way without changing the
        /// direction the next `repeat-jump` takes.
        #[test]
        fn repeat_jump_repeats_the_last_jump_in_either_direction() {
            let forward_c = (ReadlineCmd::ForwardJump, Some('c'));
            let repeat = (ReadlineCmd::RepeatJump, None);
            let reverse = (ReadlineCmd::ReverseRepeatJump, None);
            assert_jumps(&[
                // The boundary: a till jump repeated on an empty line leaves
                // the cursor where it is.
                (
                    "^",
                    &[(ReadlineCmd::ForwardJumpTill, Some('a')), repeat],
                    "^",
                    false,
                ),
                ("^abcabc", &[forward_c, repeat], "abcab^c", true),
                ("^abcabc", &[forward_c, repeat, reverse], "ab^cabc", true),
                (
                    "^abcabc",
                    &[forward_c, repeat, reverse, repeat],
                    "abcab^c",
                    true,
                ),
                (
                    "^abcabc",
                    &[(ReadlineCmd::ForwardJumpTill, Some('c')), repeat],
                    "abca^bc",
                    true,
                ),
                (
                    "abcabc^",
                    &[(ReadlineCmd::BackwardJumpTill, Some('a')), repeat],
                    "a^bcabc",
                    true,
                ),
                (
                    "abc^",
                    &[(ReadlineCmd::BackwardJump, Some('a')), reverse],
                    "^abc",
                    false,
                ),
            ]);
        }

        /// Verifies: REQ-SHELL-274. Technique: boundary. Oracle: specification.
        ///
        /// With no jump before them the repeats fail and leave the cursor; a
        /// jump that has no character to read does nothing.
        #[test]
        fn repeats_without_an_earlier_jump_fail() {
            assert_jumps(&[
                ("a^bc", &[(ReadlineCmd::RepeatJump, None)], "a^bc", false),
                (
                    "a^bc",
                    &[(ReadlineCmd::ReverseRepeatJump, None)],
                    "a^bc",
                    false,
                ),
            ]);
            assert_eq!(
                jumped("a^bc", &[(ReadlineCmd::ForwardJump, None)]).0,
                "a^bc"
            );
        }
    }

    mod brackets {
        use super::{ReadlineCmd, with_cursor_marked, with_reader};

        /// Asserts every case: the line before, the command, the line after
        /// and the status.
        fn assert_bracket_jumps(cases: &[(&str, ReadlineCmd, &str, bool)]) {
            for &(before, command, expected, status) in cases {
                let outcome = with_reader(before, |reader| {
                    reader.handle_readline_command(command);
                    (
                        with_cursor_marked(reader),
                        reader.input_data.function_status,
                    )
                });
                assert_eq!(
                    outcome,
                    (expected.to_owned(), status),
                    "{before:?} {command:?}"
                );
            }
        }

        /// Verifies: REQ-SHELL-275. Technique: partition. Oracle: specification.
        ///
        /// `jump-to-matching-bracket` moves from a bracket of `([{}])` to the
        /// one matching it, across nested pairs, and from any other character
        /// to the next right bracket.
        #[test]
        fn jump_to_matching_bracket_moves_to_the_matching_bracket() {
            let to = ReadlineCmd::JumpToMatchingBracket;
            assert_bracket_jumps(&[
                ("^(ab)", to, "(ab^)", true),
                ("(ab^)", to, "^(ab)", true),
                ("^(a(b)c)", to, "(a(b)c^)", true),
                ("(a^(b)c)", to, "(a(b^)c)", true),
                ("^[ab]", to, "[ab^]", true),
                ("{ab^}", to, "^{ab}", true),
                ("x^ (ab)", to, "x (ab^)", true),
                ("a^b", to, "a^b", false),
                ("^(ab", to, "^(ab", false),
            ]);
        }

        /// Verifies: REQ-SHELL-275. Technique: partition. Oracle: specification.
        ///
        /// `jump-till-matching-bracket` stops one character inside the pair,
        /// and from just inside one bracket jumps to just inside the other.
        #[test]
        fn jump_till_matching_bracket_stops_one_character_inside() {
            let till = ReadlineCmd::JumpTillMatchingBracket;
            assert_bracket_jumps(&[
                ("^(ab)", till, "(a^b)", true),
                ("(^ab)", till, "(a^b)", true),
                ("(a^b)", till, "(^ab)", true),
                ("(ab^)", till, "(^ab)", true),
                ("x^ (ab)", till, "x (a^b)", true),
                ("a^b", till, "a^b", false),
            ]);
        }
    }

    mod insert_lines {
        use super::{ReadlineCmd, assert_edits};

        /// Verifies: REQ-SHELL-268. Technique: partition. Oracle: specification.
        ///
        /// `insert-line-over` and `insert-line-under` add an empty line above
        /// or below the cursor's line and put the cursor on it.
        #[test]
        fn insert_line_commands_add_an_empty_line_around_the_cursor() {
            assert_edits(&[
                ("ab\nc^d", &[ReadlineCmd::InsertLineOver], "ab\n^\ncd"),
                ("a^b", &[ReadlineCmd::InsertLineOver], "^\nab"),
                ("a^b\ncd", &[ReadlineCmd::InsertLineUnder], "ab\n^\ncd"),
                ("a^b", &[ReadlineCmd::InsertLineUnder], "ab\n^"),
            ]);
        }
    }
}
