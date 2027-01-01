// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `lib/math-equation.vala`; ported to Rust, without GTK, one undo
//! step per command.
//!
//! The display's text and its editing: lib/math-equation.vala's
//! `MathEquation`, without GTK.
//!
//! Upstream's equation was a `GtkSource.Buffer` that overrode its own
//! `insert_text` and `delete_range` to keep an undo history, to group the
//! digits of numbers and to keep the last answer, shown in bold, apart from
//! what was typed around it. Here the [`Editor`] is that state and nothing
//! else: the text in characters, the cursor and the selection, the answer's
//! span with its value, the number mode of the superscript and subscript
//! buttons, the status line's message, the undo and redo history and the
//! settings it formats by. Every operation of upstream's is a method of the
//! same name and behaviour; the program mirrors the text, the cursor, the
//! selection and the answer's span into its `GtkSourceView` after each, and
//! routes the view's own editing -- typing, the keys that delete, a drop --
//! through [`Editor::replace_text`]. What a solve does with the text is
//! [`crate::session`]'s.
//!
//! Positions are characters, as upstream's `GtkTextIter` offsets are. The
//! history keeps upstream's shape: a snapshot is taken before each command
//! that changes the text, the answer and its status following the snapshot
//! on top (upstream's `state` was that very object, :467), and undo gives
//! the answer back as it stood before the change (:569). A command is one
//! step, a replacement included, where upstream inferred the steps from the
//! buffer's signals and an idle callback and now and then took two for one
//! command (the porting specification, 1.3).

mod bits;
mod bound;
mod buffer;
mod edit;
mod format;
mod history;
mod insert;

use std::ops::Range;

use self::buffer::Buffer;
use self::history::{Snapshot, Stack};
use crate::budget::{Budget, Limits};
use crate::equation::Settings;
use crate::form::{Form, Shown};
use crate::number::{Number, literal};
use crate::serialiser::Serialiser;
use crate::text::Text;

/// What the digit buttons write (`NumberMode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum NumberMode {
    /// Digits as they are.
    #[default]
    Normal,
    /// Superscript digits: an exponent.
    Superscript,
    /// Subscript digits: a base or a root's degree.
    Subscript,
}

/// Where [`Editor::insert_between`] leaves the cursor (`CursorGravity`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum CursorGravity {
    /// Before the text inserted in front.
    Before,
    /// After the text inserted in front.
    Start,
    /// Before the text inserted behind.
    #[default]
    End,
    /// After the text inserted behind.
    After,
}

/// A solved equation for the history view (`history_signal`).
#[derive(Debug, Clone)]
pub struct HistoryEntry {
    /// The display as it stood, `\cdot` written `\u{d7}`.
    pub equation: String,
    /// The answer.
    pub answer: Number,
    /// The base numbers were written in.
    pub base: u32,
    /// The base the answer is written in.
    pub representation_base: u32,
    /// The form the display shows the answer in first.
    pub form: Form,
    /// The solve's number among the editor's solves, one more each solve:
    /// the identity by which the display's result names its calculation
    /// ([`Editor::shown_solve`]).
    pub solve: u64,
}

/// How the answer's span shows the answer (Q-601): the form it is written
/// in, and whether its text is not its value, which is marked "\u{2248}".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Presentation {
    /// The form.
    form: Form,
    /// Whether the text is not the value.
    approximate: bool,
}

impl Presentation {
    /// How a shown number is presented.
    fn of(shown: &Shown) -> Self {
        Self {
            form: shown.form,
            approximate: shown.approximate,
        }
    }
}

/// The flags upstream's buffer kept while one operation called another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Flags {
    /// The history is being applied, or the text reformatted: no snapshot
    /// is taken (`in_undo_operation`).
    undo_operation: bool,
    /// Separators or the answer are being rewritten: the edit is the
    /// buffer's alone (`in_reformat`).
    reformatting: bool,
}

/// Where the command being run stands in the history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Step {
    /// A deletion was made in this command, so that the insertion that
    /// follows it replaces and takes no snapshot of its own (`in_delete`,
    /// which upstream cleared once the main loop was idle).
    after_delete: bool,
    /// A snapshot was taken in this command already.
    pushed: bool,
    /// How deep commands are nested: an operation that calls another is
    /// one command.
    depth: u32,
}

/// The display's text and everything its editing keeps (`MathEquation`).
#[derive(Debug, Clone)]
pub struct Editor {
    /// The text, the cursor, the selection and the answer's span.
    buffer: Buffer,
    /// The base, the word size, the angle unit and the precision.
    settings: Settings,
    /// How numbers are written: its base is the settings' base.
    serialiser: Serialiser,
    /// What the digit buttons write.
    number_mode: NumberMode,
    /// Whether a minus would be a superscript minus now.
    can_super_minus: bool,
    /// How the answer's span shows the answer (Q-601).
    presentation: Presentation,
    /// Upstream's `state`: the answer, whether a solve made it, and the
    /// status, as a snapshot that is the history's top while `linked`.
    state: Snapshot,
    /// Whether `state` is the undo history's top, which upstream's object
    /// was until the next undo or redo.
    linked: bool,
    /// The snapshots undo returns to, the latest last, `state` above them
    /// while `linked`.
    undo: Stack<Snapshot>,
    /// The snapshots redo returns to, the latest last.
    redo: Stack<Snapshot>,
    /// The characters of the display the last solve's error is about.
    error: Option<(usize, usize)>,
    /// Whether a solve is running, which [`crate::session`] says: an edit
    /// then keeps the status.
    solving: bool,
    /// The solves the editor has made, which numbers the next; kept apart
    /// from the undo history, so that no two solves share a number.
    solves: u64,
    /// The flags of nested operations.
    flags: Flags,
    /// The command being run.
    step: Step,
}

impl Editor {
    /// An empty display that reads and writes numbers by `settings` and
    /// `serialiser`; the serialiser's base and representation base are made
    /// the settings' base. The answer is zero, as upstream's is at start.
    #[must_use]
    pub fn new(settings: Settings, mut serialiser: Serialiser) -> Self {
        serialiser.base = settings.base;
        serialiser.representation_base = settings.base;
        let answer = Number::integer(settings.precision, 0);
        Self {
            buffer: Buffer::default(),
            settings,
            serialiser,
            number_mode: NumberMode::Normal,
            can_super_minus: false,
            presentation: Presentation::default(),
            state: Snapshot::initial(answer),
            linked: false,
            undo: Stack::default(),
            redo: Stack::default(),
            error: None,
            solving: false,
            solves: 0,
            flags: Flags::default(),
            step: Step::default(),
        }
    }

    /// The text (`display`).
    #[must_use]
    pub fn display(&self) -> String {
        self.buffer.text()
    }

    /// Where the cursor is, in characters.
    #[must_use]
    pub fn cursor(&self) -> usize {
        self.buffer.cursor()
    }

    /// The selected characters, where some are.
    #[must_use]
    pub fn selection(&self) -> Option<Range<usize>> {
        let (start, end) = self.buffer.selection();
        self.buffer.has_selection().then_some(start..end)
    }

    /// The characters that show the last answer, in bold upstream.
    #[must_use]
    pub fn answer_span(&self) -> Option<Range<usize>> {
        self.buffer.answer().map(|(start, end)| start..end)
    }

    /// The characters of the display the last solve's error is about
    /// (`error_token_start`, `error_token_end`); none where they are no
    /// characters.
    #[must_use]
    pub fn error_span(&self) -> Option<Range<usize>> {
        self.error
            .filter(|(start, end)| end > start)
            .map(|(start, end)| start..end)
    }

    /// The status line's message, untranslated; none for an empty line.
    #[must_use]
    pub fn status(&self) -> Option<&Text> {
        self.state.record.status.as_ref()
    }

    /// What the digit buttons write.
    #[must_use]
    pub fn number_mode(&self) -> NumberMode {
        self.number_mode
    }

    /// The last answer, which `_` names (`answer`).
    #[must_use]
    pub fn answer(&self) -> &Number {
        &self.state.record.answer
    }

    /// The form the answer is shown in.
    #[must_use]
    pub fn form(&self) -> Form {
        self.presentation.form
    }

    /// The forms the display's result can be switched between
    /// ([`Editor::switch_form`]): those the answer offers in the base it is
    /// written in, and last the one it is shown in where that is none of
    /// them -- the continued fraction `cfrac` asks for -- so that the
    /// switch leaves it; while the display shows the answer and nothing
    /// else; none otherwise.
    #[must_use]
    pub fn forms(&self) -> Vec<Form> {
        if !self.is_result() {
            return Vec::new();
        }
        let mut serialiser = self.serialiser.clone();
        serialiser.representation_base =
            self.state.record.answer_base.unwrap_or(self.settings.base);
        let mut forms = serialiser.forms(
            &self.state.record.answer,
            &Budget::new(Limits::interactive()),
        );
        if !forms.contains(&self.presentation.form) {
            forms.push(self.presentation.form);
        }
        forms
    }

    /// A number shown as the display shows numbers, in `base` and in
    /// `form` where the number offers it, with its marker (Q-601): what the
    /// history shows of an answer; zero, exactly, where the number cannot
    /// be written -- a part infinite, the budget spent.
    #[must_use]
    pub fn shown_in_base(&self, number: &Number, base: u32, form: Form) -> Shown {
        let mut serialiser = self.serialiser.clone();
        serialiser.base = base;
        serialiser.representation_base = base;
        match serialiser.show(number, form, &mut Budget::new(Limits::interactive())) {
            Ok(shown) => shown,
            Err(_) => Shown {
                text: serialiser.zero(),
                ..Shown::default()
            },
        }
    }

    /// The forms a number offers as the display shows numbers, in `base`
    /// (Q-601): the decimal, and the fractions and the recurring decimal of
    /// an exact rational that is no integer.
    #[must_use]
    pub fn forms_in_base(&self, number: &Number, base: u32) -> Vec<Form> {
        let mut serialiser = self.serialiser.clone();
        serialiser.base = base;
        serialiser.representation_base = base;
        serialiser.forms(number, &Budget::new(Limits::interactive()))
    }

    /// Whether the display shows the answer and nothing else, in a text
    /// that is not its value: marked "\u{2248}" (Q-601).
    #[must_use]
    pub fn is_approximate(&self) -> bool {
        self.presentation.approximate && self.is_result()
    }

    /// The base, the word size, the angle unit and the precision.
    #[must_use]
    pub fn settings(&self) -> Settings {
        self.settings
    }

    /// How numbers are written.
    #[must_use]
    pub fn serialiser(&self) -> &Serialiser {
        &self.serialiser
    }

    /// Whether the display is empty (`is_empty`).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buffer.length() == 0
    }

    /// Whether the display shows the answer and nothing else (`is_result`).
    #[must_use]
    pub fn is_result(&self) -> bool {
        self.equation() == history::ANSWER_NAME && self.display() != history::ANSWER_NAME
    }

    /// Whether the display is a sign, a radix or a sign and a radix, which
    /// reads as no number yet (`is_sign_radix`).
    #[must_use]
    pub fn is_sign_radix(&self) -> bool {
        let display = self.display();
        let mut characters = display.chars();
        let first = characters.next();
        let second = characters.next();
        let third = characters.next();
        let radix = self.serialiser.radix;
        let is_sign = |character: char| matches!(character, '+' | '-' | '\u{2212}');
        match (first, second, third) {
            (Some(only), None, None) => is_sign(only) || only == radix,
            (Some(sign), Some(point), None) => is_sign(sign) && point == radix,
            _ => false,
        }
    }

    /// The number the display shows: the answer where it shows the
    /// answer, else the text read as a number of the base, if it is one
    /// (`number`).
    #[must_use]
    pub fn number(&self) -> Option<Number> {
        if self.is_result() {
            return Some(self.state.record.answer.clone());
        }
        literal::read(
            &self.equation(),
            self.settings.base,
            self.settings.precision,
        )
        .ok()
    }

    /// Whether undo has a snapshot to return to (`has_undo_action`).
    #[must_use]
    pub fn has_undo(&self) -> bool {
        self.linked || !self.undo.is_empty()
    }

    /// Whether redo has a snapshot to return to (`has_redo_action`).
    #[must_use]
    pub fn has_redo(&self) -> bool {
        !self.redo.is_empty()
    }
}
