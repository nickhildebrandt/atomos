// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `lib/math-equation.vala`; ported to Rust, an error's span taken
//! back through the reading that made the equation.
//!
//! The display as numbers are written in it: lib/math-equation.vala's
//! `equation`, `reformat_separators`, `count_digits`, `reformat_ans`,
//! `reformat_display`, the error token's corrections and the properties
//! that change how numbers are written.
//!
//! The display shows the digits of numbers grouped, as the serialiser
//! writes them, and the answer as its digits; the equation an evaluation
//! reads has the separators between digits dropped, the radix as `.` and
//! the answer as `_`. An error's characters are counted in the equation,
//! and are taken back into the display through the very reading that made
//! the equation, where upstream counted every separator before them and
//! added the answer's length (`error_token_fix_thousands_separator`, the
//! `error_token_start` getter: a space between a function and its argument
//! moved the mark). The brackets around them are then taken in as upstream
//! took them (`error_token_fix_parenthesis`, :1469-1530).

use super::buffer::{Buffer, Splice};
use super::history::ANSWER_NAME;
use super::{Editor, Presentation};
use crate::error::{Error, Kind};
use crate::number::{AngleUnit, literal};
use crate::serialiser::{Format, Serialiser};

impl Editor {
    /// The text an evaluation reads (`equation`): the answer's span as
    /// `_`, separators between digits dropped, a radix next to a digit
    /// `.`.
    #[must_use]
    pub fn equation(&self) -> String {
        self.equation_characters()
            .map(|(character, _)| character)
            .collect()
    }

    /// How many characters the equation has: what the bound counts
    /// ([`super::bound`]), as the evaluation counts them.
    pub(super) fn equation_length(&self) -> usize {
        self.equation_characters().count()
    }

    /// Sets the digits of the fraction at most (`accuracy`), and writes the
    /// display anew.
    pub fn set_accuracy(&mut self, trailing_digits: usize) {
        if self.serialiser.trailing_digits == trailing_digits {
            return;
        }
        self.serialiser.trailing_digits = trailing_digits;
        self.reformat_display();
    }

    /// Sets whether digits are grouped (`show_thousands_separators`), and
    /// writes the display anew.
    pub fn set_show_separators(&mut self, show_separators: bool) {
        if self.serialiser.show_separators == show_separators {
            return;
        }
        self.serialiser.show_separators = show_separators;
        self.reformat_display();
    }

    /// Sets whether fractions keep their trailing zeroes
    /// (`show_trailing_zeroes`), and writes the display anew.
    pub fn set_show_zeroes(&mut self, show_zeroes: bool) {
        if self.serialiser.show_zeroes == show_zeroes {
            return;
        }
        self.serialiser.show_zeroes = show_zeroes;
        self.reformat_display();
    }

    /// Sets the format (`number_format`), and writes the display anew.
    pub fn set_format(&mut self, format: Format) {
        if self.serialiser.format == format {
            return;
        }
        self.serialiser.format = format;
        self.reformat_display();
    }

    /// Sets the base (`number_base`): the display is written anew, and a
    /// number being typed is written in the new base; a setting, which the
    /// bound does not judge (the editor's bound).
    pub fn set_base(&mut self, base: u32) {
        self.setting(|editor| {
            if editor.serialiser.base == base && editor.serialiser.representation_base == base {
                return;
            }
            let number = editor.number();
            editor.settings.base = base;
            editor.serialiser.base = base;
            editor.serialiser.representation_base = base;
            editor.reformat_display();
            if !editor.is_empty()
                && !editor.is_result()
                && !editor.is_sign_radix()
                && let Some(number) = number
            {
                editor.set_number_as_input(&number);
            }
        });
    }

    /// Sets the unit of angles (`angle_units`).
    pub fn set_angle(&mut self, angle: AngleUnit) {
        self.settings.angle = angle;
    }

    /// Whether a character is a digit of the representation base
    /// (`isdigit`): of any script, and `a` to `f` in hexadecimal.
    pub(super) fn is_digit(&self, character: char) -> bool {
        is_digit(&self.serialiser, character)
    }

    /// The equation's characters, each with the characters of the display
    /// it stands for ([`equation_characters`]).
    fn equation_characters(&self) -> impl Iterator<Item = (char, (usize, usize))> + '_ {
        equation_characters(&self.buffer, &self.serialiser)
    }

    /// Writes the answer anew and regroups the digits
    /// (`reformat_display`), as a change of how numbers are written asks.
    fn reformat_display(&mut self) {
        self.reformat_answer();
        self.reformat_separators();
    }

    /// Switches the result the display shows to the next form it offers
    /// (Q-601, M12.83): the decimal, the improper fraction, the mixed number
    /// and the recurring decimal in turn, each where the result offers it;
    /// from a continued fraction, which only `cfrac` asks for, to the
    /// decimal. One step of the history, so that undo shows the form
    /// before. Nothing happens where the display shows no result, or one
    /// with a single form.
    pub fn switch_form(&mut self) {
        let forms = self.forms();
        if forms.len() < 2 {
            return;
        }
        self.command(|editor| {
            editor.push_undo_stack();
            editor.presentation.form = editor.presentation.form.next(&forms);
            editor.reformat_answer();
        });
    }

    /// Writes the answer's span anew as the serialiser writes the answer
    /// now, in the form it is shown in where it still offers it, else as a
    /// decimal (`reformat_ans`); a failure to write it is the status
    /// line's, which is emptied otherwise.
    fn reformat_answer(&mut self) {
        let Some((start, end)) = self.buffer.answer() else {
            return;
        };
        self.serialiser.representation_base =
            self.state.record.answer_base.unwrap_or(self.settings.base);
        let answer = self.state.record.answer.clone();
        let (shown, failure) = self.shown(&answer, self.presentation.form);
        self.serialiser.representation_base = self.settings.base;
        self.presentation = Presentation::of(&shown);
        let written = shown.text;
        let shown: String = self.buffer.characters()[start..end].iter().collect();
        if shown != written {
            let saved = self.flags;
            self.flags.undo_operation = true;
            self.flags.reformatting = true;
            self.delete_range(start, end);
            let characters: Vec<char> = written.chars().collect();
            self.insert_text(start, &characters);
            self.buffer
                .set_answer(Some((start, start + characters.len())));
            self.flags.undo_operation = saved.undo_operation;
            self.flags.reformatting = saved.reformatting;
        }
        self.state.record.status = failure.map(|error| error.text);
    }

    /// Groups the digits of every number outside the answer as the
    /// serialiser does (`reformat_separators`): a separator is inserted
    /// where a group ends, a separator where none belongs is deleted, and
    /// one outside a number is written as the base's separator.
    ///
    /// Upstream inserted and deleted one separator at a time, each edit
    /// moving every character after it: a number of n digits took n/3
    /// edits of the whole text, quadratic work on GTK's thread for a long
    /// paste. Here one reading of the text lists every edit, and the
    /// buffer makes them in one pass ([`super::buffer::Buffer::rewrite`]), its marks
    /// moved as the edits one by one would move them.
    pub(super) fn reformat_separators(&mut self) {
        let splices = self.separator_splices();
        self.buffer.rewrite(&splices);
    }

    /// The edits that group the digits, in the order of the text: at each
    /// separator, the separator deleted and the base's put back where one
    /// belongs; before each digit that ends a group, a separator put in.
    fn separator_splices(&self) -> Vec<Splice> {
        let text = self.buffer.characters();
        let answer = self.buffer.answer();
        let show = self.serialiser.show_separators;
        let size = i64::try_from(self.serialiser.group_size()).unwrap_or(0);
        let separator = self.serialiser.group_separator();
        let mut splices = Vec::new();
        let mut in_number = false;
        let mut in_radix = false;
        let mut last_is_separator = false;
        let mut digit_offset: i64 = 0;
        for (offset, &character) in text.iter().enumerate() {
            let expect_separator = show
                && in_number
                && !in_radix
                && !last_is_separator
                && digit_offset > 0
                && size > 0
                && digit_offset % size == 0;
            last_is_separator = false;
            if answer.is_some_and(|(start, end)| offset >= start && offset <= end) {
                in_number = false;
                in_radix = false;
                continue;
            }
            if self.is_digit(character) {
                if !in_number {
                    digit_offset = self.count_digits(&text[offset + 1..]) + 1;
                }
                in_number = true;
                if expect_separator {
                    splices.push(Splice::insertion(offset, separator));
                    last_is_separator = true;
                }
                digit_offset -= 1;
            } else if character == self.serialiser.radix {
                in_number = true;
                in_radix = true;
            } else if self.serialiser.is_separator(character) {
                let kept = expect_separator || !in_number;
                splices.push(Splice::replacement(offset, kept.then_some(separator)));
                last_is_separator = kept;
            } else {
                in_number = false;
                in_radix = false;
            }
        }
        splices
    }

    /// The digits that follow, a single separator between two of them
    /// allowed (`count_digits`).
    fn count_digits(&self, text: &[char]) -> i64 {
        let mut count = 0;
        let mut following_separator = false;
        for &character in text {
            if self.serialiser.is_separator(character) {
                if following_separator {
                    return count;
                }
                following_separator = true;
            } else if self.is_digit(character) {
                following_separator = false;
                count += 1;
            } else {
                return count;
            }
        }
        count
    }

    /// Shows a solve's failure: its message on the status line and, where
    /// upstream marked characters for it, those characters of the display
    /// selected, with the brackets around them that belong to them.
    /// `equation` is the text that was evaluated; where the display no
    /// longer reads as it, nothing is selected.
    pub(crate) fn show_error(&mut self, error: &Error, equation: &str) {
        self.state.record.status = Some(error.text.clone());
        let marked = matches!(
            error.kind,
            Kind::UnknownVariable | Kind::UnknownFunction | Kind::UnknownUnit | Kind::Mathematical
        );
        let read: Vec<_> = self.equation_characters().collect();
        let unchanged = read
            .iter()
            .map(|(character, _)| *character)
            .eq(equation.chars());
        let characters = error
            .span
            .as_ref()
            .filter(|_| marked && unchanged)
            .and_then(|span| {
                let first = read.get(span.start)?;
                let last = read.get(span.end.checked_sub(1)?)?;
                Some((first.1.0, last.1.1)).filter(|(start, end)| start < end)
            });
        self.error = characters.map(|(start, end)| self.with_brackets(start, end));
        if let Some((start, end)) = self.error {
            self.buffer.select(start, end);
        }
    }

    /// The error's characters with the brackets that belong to them
    /// (`error_token_fix_parenthesis`): closing brackets after them for
    /// opening ones left open inside, opening ones before them for closing
    /// ones inside, then pairs of brackets right around them.
    fn with_brackets(&self, mut start: usize, mut end: usize) -> (usize, usize) {
        let characters = self.buffer.characters();
        let mut open: i64 = 0;
        for character in &characters[start..end] {
            match character {
                '(' => open += 1,
                ')' => open -= 1,
                _ => {}
            }
        }
        while open > 0 && characters.get(end) == Some(&')') {
            end += 1;
            open -= 1;
        }
        while open < 0 && start > 0 && characters[start - 1] == '(' {
            start -= 1;
            open += 1;
        }
        while start > 0 && characters[start - 1] == '(' && characters.get(end) == Some(&')') {
            start -= 1;
            end += 1;
        }
        (start, end)
    }
}

/// Whether a character is a digit of the serialiser's representation base
/// (`isdigit`): of any script, and `a` to `f` in hexadecimal.
fn is_digit(serialiser: &Serialiser, character: char) -> bool {
    if serialiser.representation_base == 16 {
        literal::hexadecimal_digit(character).is_some()
    } else {
        literal::is_decimal_digit(character)
    }
}

/// The equation's characters of a display's text as `serialiser` reads it,
/// each with the characters of the display it stands for: the answer's `_`
/// for its whole span, the space after it for none at its end; a separator
/// between two digits read past, a radix next to a digit read as `.`. One
/// reading, made as it is asked for and each character judged a digit once,
/// which the equation, its length and an error's place share.
pub(super) fn equation_characters<'a>(
    buffer: &'a Buffer,
    serialiser: &'a Serialiser,
) -> impl Iterator<Item = (char, (usize, usize))> + 'a {
    let answer = buffer.answer();
    let mut spliced = buffer
        .characters()
        .iter()
        .enumerate()
        .flat_map(move |(offset, &character)| match answer {
            Some((start, end)) if offset >= start && offset < end => {
                let mut name = ANSWER_NAME.chars().zip([(start, end), (end, end)]);
                if offset == start {
                    [name.next(), name.next()]
                } else {
                    [None, None]
                }
            }
            _ => [Some((character, (offset, offset + 1))), None],
        })
        .flatten()
        .map(|(character, span)| (character, span, is_digit(serialiser, character)));
    let separator = serialiser.group_separator();
    let radix = serialiser.radix;
    let mut next = spliced.next();
    let mut last_is_digit = false;
    std::iter::from_fn(move || {
        loop {
            let (character, span, digit) = next.take()?;
            next = spliced.next();
            let next_is_digit = next.is_some_and(|(_, _, next_digit)| next_digit);
            let follows_digit = std::mem::replace(&mut last_is_digit, digit);
            if character == separator && follows_digit && next_is_digit {
                continue;
            }
            if character == radix && (follows_digit || next_is_digit) {
                return Some(('.', span));
            }
            return Some((character, span));
        }
    })
}
