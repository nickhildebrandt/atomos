// SPDX-License-Identifier: GPL-3.0-or-later

//! What the buttons and the keys upstream handled itself write and delete:
//! lib/math-equation.vala's `insert` and its kin (:884-1251),
//! `backspace`, `delete_next`, `clear`, `remove_trailing_spaces` and the
//! `number_mode` property.
//!
//! [`Editor::insert`] rewrites as upstream's did (the porting
//! specification, 2.8): `\u{d7}` after `\u{d7}` is `^`, `>` after `>` is
//! `\u{226b}` and after `\u{226b}` is `\u{22d9}`, `<` after `<` is
//! `\u{226a}`; a superscript digit or minus ends a superscript minus, and
//! anything but superscript and subscript digits and the superscript minus
//! ends the number mode; the selection is replaced.

use super::{CursorGravity, Editor, NumberMode};
use crate::form::OVERLINE;
use crate::number::{Number, literal};

/// The superscript digits, zero to nine.
const SUPERSCRIPT_DIGITS: &str =
    "\u{2070}\u{b9}\u{b2}\u{b3}\u{2074}\u{2075}\u{2076}\u{2077}\u{2078}\u{2079}";

/// What the number modes write: the superscript minus, the superscript
/// digits and the subscript digits.
const SCRIPT_CHARACTERS: &str = "\u{207b}\
    \u{2070}\u{b9}\u{b2}\u{b3}\u{2074}\u{2075}\u{2076}\u{2077}\u{2078}\u{2079}\
    \u{2080}\u{2081}\u{2082}\u{2083}\u{2084}\u{2085}\u{2086}\u{2087}\u{2088}\u{2089}";

/// The subscript digits, zero to nine.
const SUBSCRIPT_DIGITS: &str =
    "\u{2080}\u{2081}\u{2082}\u{2083}\u{2084}\u{2085}\u{2086}\u{2087}\u{2088}\u{2089}";

/// The superscript minus.
const SUPERSCRIPT_MINUS: &str = "\u{207b}";

/// The minus sign.
const MINUS: &str = "\u{2212}";

impl Editor {
    /// Inserts text at the cursor, replacing the selection, with upstream's
    /// rewrites (`insert`); refused where the expression would grow longer
    /// than an evaluation reads (the editor's bound on input).
    pub fn insert(&mut self, text: &str) {
        self.inserted(text);
    }

    /// Inserts `start` before the selection and `end` after it, the cursor
    /// left by `gravity`, one step of the history (`insert_between`);
    /// refused where the expression would grow longer than an evaluation
    /// reads.
    pub fn insert_between(&mut self, start: &str, end: &str, gravity: CursorGravity) {
        self.inserted_between(start, end, gravity);
    }

    /// Inserts a bracket (`insert_brackets`): both around a selection;
    /// else the closing one where an opening one before the cursor is
    /// still open and does not stand right before it, the opening one
    /// otherwise.
    pub fn insert_brackets(&mut self, opening: char, closing: char) {
        self.command(|editor| {
            if editor.buffer.has_selection() {
                editor.insert_between(
                    &opening.to_string(),
                    &closing.to_string(),
                    CursorGravity::End,
                );
                return;
            }
            let cursor = editor.buffer.cursor();
            let mut is_closing = false;
            if cursor > 0 && editor.buffer.character(cursor - 1) != Some(opening) {
                let before = &editor.buffer.characters()[..cursor];
                let opened = before
                    .iter()
                    .filter(|character| **character == opening)
                    .count();
                let closed = before
                    .iter()
                    .filter(|character| **character == closing)
                    .count();
                is_closing = opened > closed;
            }
            editor.insert(&if is_closing { closing } else { opening }.to_string());
        });
    }

    /// Inserts a function's name (`insert_function`): applied to the
    /// selection in brackets, or with brackets where they are forced, else
    /// followed by a space; after a letter, a space before it.
    pub fn insert_function(&mut self, name: &str, force_brackets: bool) {
        self.command(|editor| {
            let (start, _) = editor.buffer.selection();
            let space = if editor.follows_word(start) { " " } else { "" };
            if editor.buffer.has_selection() || force_brackets {
                editor.insert_between(&format!("{space}{name}("), ")", CursorGravity::End);
            } else {
                editor.insert(&format!("{space}{name} "));
            }
        });
    }

    /// Inserts a symbol (`insert_symbol`): applied to the selection in
    /// brackets, after it where `after` says, else at the cursor.
    pub fn insert_symbol(&mut self, symbol: &str, after: bool) {
        self.command(|editor| {
            if !editor.buffer.has_selection() {
                editor.insert(symbol);
            } else if after {
                editor.insert_between("(", &format!("){symbol}"), CursorGravity::After);
            } else {
                editor.insert_between(&format!("{symbol}("), ")", CursorGravity::End);
            }
        });
    }

    /// Inserts a name (`insert_alpha`), a space between it and a letter or
    /// `_` on either side.
    pub fn insert_alpha(&mut self, text: &str) {
        self.command(|editor| {
            let (start, end) = editor.buffer.selection();
            let start_space = if editor.follows_word(start) { " " } else { "" };
            let end_space = if editor.buffer.character(end).is_some_and(is_word_character) {
                " "
            } else {
                ""
            };
            editor.insert(&format!("{start_space}{text}{end_space}"));
        });
    }

    /// Inserts a square (`insert_square`): of the selection in brackets,
    /// else `\u{b2}` at the cursor, after a space where a superscript digit
    /// stands before it.
    pub fn insert_square(&mut self) {
        self.command(|editor| {
            if editor.buffer.has_selection() {
                editor.insert_between("(", ")\u{b2}", CursorGravity::After);
                return;
            }
            if editor
                .before_cursor()
                .is_some_and(|character| SUPERSCRIPT_DIGITS.contains(character))
            {
                editor.insert(" \u{b2}");
            } else {
                editor.insert("\u{b2}");
            }
        });
    }

    /// Inserts a root (`insert_nth_root`): of the selection in brackets,
    /// else `\u{221a}` with the cursor before it; either way the digits are
    /// subscript next, the root's degree.
    pub fn insert_nth_root(&mut self) {
        self.command(|editor| {
            let made = if editor.buffer.has_selection() {
                editor.inserted_between("\u{221a}(", ")", CursorGravity::Before)
            } else {
                let before = editor.buffer.create_mark(editor.buffer.cursor(), true);
                let made = editor.inserted("\u{221a}");
                let cursor = editor.buffer.mark(before);
                editor.buffer.select(cursor, cursor);
                editor.buffer.delete_mark(before);
                made
            };
            if made {
                editor.set_number_mode(NumberMode::Subscript);
            }
        });
    }

    /// Inserts a logarithm (`insert_logarithm`): `log`, before the
    /// selection in brackets where there is one; the digits are subscript
    /// next, its base.
    pub fn insert_logarithm(&mut self) {
        if self.buffer.has_selection() && !self.admits(&self.logarithm_around_selection()) {
            return;
        }
        self.command(|editor| {
            if editor.buffer.has_selection() {
                editor.insert_between("(", ")", CursorGravity::Before);
            }
            if editor.inserted("log") {
                editor.set_number_mode(NumberMode::Subscript);
            }
        });
    }

    /// Inserts a digit (`insert_digit`): in the number mode's script up to
    /// nine, `A` to `F` above; nothing for sixteen and beyond.
    pub fn insert_digit(&mut self, digit: u32) {
        let Some(normal) = char::from_digit(digit, 16) else {
            return;
        };
        let index = usize::try_from(digit).unwrap_or(usize::MAX);
        let scripted = match self.number_mode {
            NumberMode::Superscript if digit < 10 => SUPERSCRIPT_DIGITS.chars().nth(index),
            NumberMode::Subscript if digit < 10 => SUBSCRIPT_DIGITS.chars().nth(index),
            _ => None,
        };
        self.insert(&scripted.unwrap_or(normal.to_ascii_uppercase()).to_string());
    }

    /// Inserts the radix (`insert_numeric_point`).
    pub fn insert_numeric_point(&mut self) {
        self.insert(&self.serialiser.radix.to_string());
    }

    /// Inserts a number as the serialiser writes it (`insert_number`).
    pub fn insert_number(&mut self, value: &Number) {
        let written = self.write(value);
        self.insert(&written);
    }

    /// Inserts an exponent (`insert_exponent`): without a selection,
    /// `base_number` and superscript digits next, or `^` where it is
    /// empty; a selected integer becomes `base_number` and the integer in
    /// superscript; any other selection becomes the exponent in brackets.
    pub fn insert_exponent(&mut self, base_number: &str) {
        self.command(|editor| editor.insert_exponent_command(base_number));
    }

    /// Inserts a minus (`insert_subtract`): the superscript minus where an
    /// exponent may begin with one, else the minus sign, which ends the
    /// number mode.
    pub fn insert_subtract(&mut self) {
        self.command(|editor| {
            if editor.number_mode == NumberMode::Superscript && editor.can_super_minus {
                if editor.inserted(SUPERSCRIPT_MINUS) {
                    editor.can_super_minus = false;
                }
            } else if editor.inserted(MINUS) {
                editor.set_number_mode(NumberMode::Normal);
            }
        });
    }

    /// Deletes the selection, or the character before the cursor
    /// (`backspace`): a digit of a recurring decimal's period with the
    /// line over it, which is drawn on it and no character of its own
    /// ([`OVERLINE`]).
    pub fn backspace(&mut self) {
        self.command(|editor| {
            if editor.is_empty() {
                return;
            }
            if editor.buffer.has_selection() {
                editor.delete_selection();
            } else {
                let cursor = editor.buffer.cursor();
                let overlined = editor.buffer.character(cursor.saturating_sub(1)) == Some(OVERLINE);
                let width = if overlined { 2 } else { 1 };
                editor.delete_range(cursor.saturating_sub(width), cursor);
            }
        });
    }

    /// Deletes the character after the cursor (`delete_next`), a digit of
    /// a period with its line.
    pub fn delete_next(&mut self) {
        self.command(|editor| {
            let cursor = editor.buffer.cursor();
            let overlined = editor.buffer.character(cursor + 1) == Some(OVERLINE);
            editor.delete_range(cursor, cursor + if overlined { 2 } else { 1 });
        });
    }

    /// Empties the display (`clear`): the number mode normal, the answer's
    /// span and the status gone. While a solve runs, the program clears
    /// through [`crate::session::Session::clear`], which cancels it too.
    pub fn clear(&mut self) {
        self.command(|editor| {
            editor.set_number_mode(NumberMode::Normal);
            editor.set_text("");
            editor.buffer.set_answer(None);
            editor.state.record.status = None;
        });
    }

    /// Deletes the spaces before the cursor (`remove_trailing_spaces`), as
    /// the superscript and subscript buttons do before an exponent or a
    /// base.
    pub fn remove_trailing_spaces(&mut self) {
        self.command(|editor| {
            let end = editor.buffer.cursor();
            let mut start = end;
            while start > 0 && editor.buffer.character(start - 1).is_some_and(is_space) {
                start -= 1;
            }
            editor.delete_range(start, end);
        });
    }

    /// Sets what the digit buttons write (`number_mode`): a minus may be a
    /// superscript minus right after superscript is chosen.
    pub fn set_number_mode(&mut self, mode: NumberMode) {
        if self.number_mode == mode {
            return;
        }
        self.can_super_minus = mode == NumberMode::Superscript;
        self.number_mode = mode;
    }

    /// Inserts as [`Editor::insert`] does, and says whether the insertion
    /// was made: a refused one changes nothing, so neither may what follows
    /// it, the number mode a button sets after its insertion.
    fn inserted(&mut self, text: &str) -> bool {
        let (start, end) = self.buffer.selection();
        if !self.admits(&self.replacement(start..end, text.chars().count())) {
            return false;
        }
        self.command(|editor| editor.insert_command(text));
        true
    }

    /// Inserts around the selection as [`Editor::insert_between`] does, and
    /// says whether the insertion was made.
    fn inserted_between(&mut self, start: &str, end: &str, gravity: CursorGravity) -> bool {
        if !self.admits(&self.around_selection(start.chars().count() + end.chars().count())) {
            return false;
        }
        self.command(|editor| editor.insert_between_command(start, end, gravity));
        true
    }

    /// Insert's body.
    fn insert_command(&mut self, text: &str) {
        if !self.buffer.has_selection() {
            let replacement = match (text, self.before_cursor()) {
                ("\u{d7}", Some('\u{d7}')) => Some("^"),
                (">", Some('>')) => Some("\u{226b}"),
                (">", Some('\u{226b}')) => Some("\u{22d9}"),
                ("<", Some('<')) => Some("\u{226a}"),
                _ => None,
            };
            if let Some(replacement) = replacement {
                let cursor = self.buffer.cursor();
                self.delete_range(cursor - 1, cursor);
                let characters: Vec<char> = replacement.chars().collect();
                self.insert_text(self.buffer.cursor(), &characters);
                return;
            }
        }
        if SUPERSCRIPT_DIGITS.contains(text) || text == SUPERSCRIPT_MINUS {
            self.can_super_minus = false;
        }
        if !SCRIPT_CHARACTERS.contains(text) {
            self.set_number_mode(NumberMode::Normal);
        }
        self.delete_selection();
        let characters: Vec<char> = text.chars().collect();
        self.insert_text(self.buffer.cursor(), &characters);
    }

    /// Insert-between's body: a snapshot, then the two insertions as one
    /// edit, the cursor placed by marks of the gravities upstream gave them.
    fn insert_between_command(&mut self, start: &str, end: &str, gravity: CursorGravity) {
        self.push_undo_stack();
        let saved = self.flags;
        self.flags.undo_operation = true;
        self.flags.reformatting = true;
        let (start_offset, _) = self.buffer.selection();
        let before = self.buffer.create_mark(start_offset, true);
        let start_mark = self.buffer.create_mark(start_offset, false);
        let characters: Vec<char> = start.chars().collect();
        self.insert_text(start_offset, &characters);
        let (_, end_offset) = self.buffer.selection();
        let end_mark = self.buffer.create_mark(end_offset, true);
        let after = self.buffer.create_mark(end_offset, false);
        let characters: Vec<char> = end.chars().collect();
        self.insert_text(end_offset, &characters);
        let cursor = self.buffer.mark(match gravity {
            CursorGravity::Before => before,
            CursorGravity::Start => start_mark,
            CursorGravity::End => end_mark,
            CursorGravity::After => after,
        });
        self.buffer.select(cursor, cursor);
        self.buffer.delete_mark(before);
        self.flags.undo_operation = saved.undo_operation;
        self.flags.reformatting = saved.reformatting;
    }

    /// Insert-exponent's body.
    fn insert_exponent_command(&mut self, base_number: &str) {
        if !self.buffer.has_selection() {
            if base_number.is_empty() {
                self.insert("^");
            } else if self.inserted(base_number) {
                self.set_number_mode(NumberMode::Superscript);
            }
            return;
        }
        let (start, end) = self.buffer.selection();
        let selected: String = self.buffer.characters()[start..end].iter().collect();
        let Some(superscript) = superscript_integer(&selected) else {
            if base_number.is_empty() {
                self.insert_between("^(", ")", CursorGravity::Before);
            } else {
                self.insert_between(&format!("{base_number}^("), ")", CursorGravity::End);
            }
            return;
        };
        let written = format!("{base_number}{superscript}");
        if !self.admits(&self.replacement(start..end, written.chars().count())) {
            return;
        }
        let before = self.buffer.create_mark(start, true);
        self.delete_selection();
        self.insert(&written);
        if base_number.is_empty() {
            let cursor = self.buffer.mark(before);
            self.buffer.select(cursor, cursor);
        }
        self.buffer.delete_mark(before);
    }

    /// The character before the cursor.
    fn before_cursor(&self) -> Option<char> {
        self.buffer
            .cursor()
            .checked_sub(1)
            .and_then(|offset| self.buffer.character(offset))
    }

    /// Whether a letter or `_` stands before an offset.
    fn follows_word(&self, offset: usize) -> bool {
        offset
            .checked_sub(1)
            .and_then(|before| self.buffer.character(before))
            .is_some_and(is_word_character)
    }
}

/// A selected integer in superscript, its minus the superscript minus:
/// what upstream's `^[\u{2212}\-]?\d+$` matched and converted; none for
/// anything else.
fn superscript_integer(text: &str) -> Option<String> {
    let digits = text.strip_prefix(['\u{2212}', '-']);
    let mut superscript = String::from(if digits.is_some() {
        SUPERSCRIPT_MINUS
    } else {
        ""
    });
    let digits = digits.unwrap_or(text);
    if digits.is_empty() {
        return None;
    }
    for character in digits.chars() {
        let value = literal::decimal_digit(character)?;
        superscript.extend(SUPERSCRIPT_DIGITS.chars().nth(usize::try_from(value).ok()?));
    }
    Some(superscript)
}

/// A letter or `_`, which a name inserted next to it is spaced from
/// (`isalpha`, as the lexer reads letters).
fn is_word_character(character: char) -> bool {
    (character.is_alphabetic() && !character.is_numeric()) || character == '_'
}

/// A space as GLib's `g_unichar_isspace` takes it: the separators of
/// Unicode, tab, line feed, carriage return and form feed, but not the
/// vertical tab or the next-line control that Rust counts as white space.
fn is_space(character: char) -> bool {
    character.is_whitespace() && !matches!(character, '\u{b}' | '\u{85}')
}
