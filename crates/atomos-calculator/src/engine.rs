// SPDX-License-Identifier: GPL-3.0-or-later

//! The program's one door to the engine: its session and editor, and the
//! person's names they solve with, said in what the equation asks of them.
//!
//! The engine's session holds the editor and the solve that may run; the
//! person's names are the workspace's [`Names`], which this applies what
//! a solve asks to change to (the engine's [`Finished`]), and a definition
//! the scope refuses says why on the status line. A financial
//! calculation runs as a solve does, off the main thread and cancelled by
//! clearing. Two things the engine does not offer are made here: a status
//! the program sets itself -- a financial calculation's failure, which the
//! engine's editor keeps to its own crate -- and the locale's radix and
//! digit separator, which the engine leaves to the program.

use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use atomos_calculator_model::budget::{Budget, Limits};
use atomos_calculator_model::constants;
use atomos_calculator_model::editor::{self, Editor as Display, NumberMode as Mode};
use atomos_calculator_model::equation::{Effect, Settings};
use atomos_calculator_model::error::Error;
use atomos_calculator_model::financial::Calculation;
use atomos_calculator_model::form::{Form, Shown};
use atomos_calculator_model::functions::user::Definition;
use atomos_calculator_model::number::{AngleUnit, Number, RandomStream};
use atomos_calculator_model::serialiser::{Format, Serialiser};
use atomos_calculator_model::session::{Finished, Outcome, Session};
use atomos_calculator_model::text::Text;
use atomos_calculator_model::units::value::Notation;
use atomos_journal::Priority;
use atomos_journal::message::calculator::CALCULATOR_RANDOMNESS_NOT_DRAWN;
use atomos_journal::message::desktop::APP_WORK_PANICKED;
use atomos_syscall_process::Errno;

use crate::equation::{Answer, NumberMode};
use crate::messages;
use crate::names::Names;
use crate::settings::NumberFormat;
use crate::task::Panicked;

pub(crate) use atomos_calculator_model::session::Job;

/// How numbers are written and read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Options {
    /// How results are written.
    pub(crate) format: NumberFormat,
    /// The digits after the radix.
    pub(crate) accuracy: u32,
    /// Whether thousands are separated.
    pub(crate) show_thousands: bool,
    /// Whether trailing zeroes stay.
    pub(crate) show_zeroes: bool,
    /// The unit of angles.
    pub(crate) angle_units: AngleUnit,
    /// The word size, in bits.
    pub(crate) word_size: u32,
    /// The base.
    pub(crate) base: u32,
    /// The bits of precision.
    pub(crate) precision: u32,
}

/// The engine's session and the person's names.
#[derive(Debug)]
pub(crate) struct Editor {
    /// The display and its solve.
    session: Session,
    /// The person's variables and functions.
    names: Names,
    /// A status the program set, which the next edit ends.
    failure: Option<Text>,
    /// A variable to store the next answer in, where the display held an
    /// expression when it was asked for.
    pending: Option<String>,
    /// The running financial calculation: its number, and the flag that
    /// cancels it.
    financing: Option<(u64, Arc<AtomicBool>)>,
    /// The last financial calculation's number.
    calculations: u64,
}

/// A financial calculation to run off the main thread: what it reads,
/// owned, and the flag that cancels it.
#[derive(Debug)]
pub(crate) struct Financing {
    /// Its number.
    number: u64,
    /// What it calculates.
    calculation: Calculation,
    /// Its fields.
    arguments: Vec<Number>,
    /// Set where the display no longer waits for it.
    cancelled: Arc<AtomicBool>,
}

impl Financing {
    /// Its number, which its result is taken in by.
    pub(crate) fn number(&self) -> u64 {
        self.number
    }

    /// Runs the calculation, bounded by the interactive limits and
    /// cancelled by its display.
    pub(crate) fn run(self) -> Result<Number, Error> {
        let mut budget = Budget::new(Limits::interactive()).cancelled_by(self.cancelled);
        self.calculation.evaluate(&self.arguments, &mut budget)
    }
}

impl Editor {
    /// An empty display at the engine's default settings, solving with
    /// `names`.
    pub(crate) fn new(names: Names) -> Self {
        Self {
            session: session(Settings::default()),
            names,
            failure: None,
            pending: None,
            financing: None,
            calculations: 0,
        }
    }

    /// The display.
    fn display(&self) -> &Display {
        self.session.editor()
    }

    /// The display, to edit.
    fn display_mut(&mut self) -> &mut Display {
        self.session.editor_mut()
    }

    /// The text.
    pub(crate) fn text(&self) -> String {
        self.display().display()
    }

    /// Places the cursor and the selection, as the view has them, and ends
    /// a status the program set.
    pub(crate) fn place(&mut self, cursor: usize, selection: Option<Range<usize>>) {
        self.failure = None;
        match selection {
            Some(range) => {
                let bound = if cursor == range.start {
                    range.end
                } else {
                    range.start
                };
                self.display_mut().select(cursor, bound);
            }
            None => self.display_mut().place_cursor(cursor),
        }
    }

    /// Text typed into the view at an offset.
    pub(crate) fn type_text(&mut self, offset: usize, text: &str) {
        self.display_mut().replace_text(offset..offset, text);
    }

    /// Characters deleted in the view.
    pub(crate) fn delete_range(&mut self, range: Range<usize>) {
        self.display_mut().replace_text(range, "");
    }

    /// The answer's span.
    pub(crate) fn ans(&self) -> Option<Range<usize>> {
        self.display().answer_span()
    }

    /// The span of the characters the last failure is about.
    pub(crate) fn error_span(&self) -> Option<Range<usize>> {
        self.display().error_span()
    }

    /// The selection.
    pub(crate) fn selection(&self) -> Option<Range<usize>> {
        self.display().selection()
    }

    /// The cursor.
    pub(crate) fn cursor(&self) -> usize {
        self.display().cursor()
    }

    /// The status line's message.
    pub(crate) fn status(&self) -> Option<Text> {
        self.failure
            .clone()
            .or_else(|| self.display().status().cloned())
    }

    /// Whether there is something to undo.
    pub(crate) fn can_undo(&self) -> bool {
        self.display().has_undo()
    }

    /// Whether there is something to redo.
    pub(crate) fn can_redo(&self) -> bool {
        self.display().has_redo()
    }

    /// The number mode.
    pub(crate) fn number_mode(&self) -> NumberMode {
        match self.display().number_mode() {
            Mode::Normal => NumberMode::Normal,
            Mode::Superscript => NumberMode::Superscript,
            Mode::Subscript => NumberMode::Subscript,
        }
    }

    /// Sets the number mode.
    pub(crate) fn set_number_mode(&mut self, mode: NumberMode) {
        let mode = match mode {
            NumberMode::Normal => Mode::Normal,
            NumberMode::Superscript => Mode::Superscript,
            NumberMode::Subscript => Mode::Subscript,
        };
        self.display_mut().set_number_mode(mode);
    }

    /// Writes and reads numbers by the options. The precision is the
    /// display's from its start: a new one starts the display anew, which
    /// happens as the window reads its settings, before anything is typed
    /// (upstream read it once, at start).
    pub(crate) fn set_options(&mut self, options: &Options) {
        if self.display().settings().precision != options.precision {
            let settings = Settings {
                precision: options.precision,
                ..self.display().settings()
            };
            self.session = session(settings);
        }
        let display = self.display_mut();
        display.set_format(match options.format {
            NumberFormat::Automatic => Format::Automatic,
            NumberFormat::Fixed => Format::Fixed,
            NumberFormat::Scientific => Format::Scientific,
            NumberFormat::Engineering => Format::Engineering,
        });
        display.set_accuracy(usize::try_from(options.accuracy).unwrap_or(9));
        display.set_show_separators(options.show_thousands);
        display.set_show_zeroes(options.show_zeroes);
        display.set_angle(options.angle_units);
        display.set_base(options.base);
        display.set_word_size(options.word_size);
        self.names.set_settings(self.display().settings());
    }

    /// The display's number, if it holds one.
    pub(crate) fn number(&self) -> Option<Number> {
        self.display().number()
    }

    /// Whether the display holds only a sign or a radix.
    pub(crate) fn is_sign_radix(&self) -> bool {
        self.display().is_sign_radix()
    }

    /// The radix.
    pub(crate) fn radix(&self) -> char {
        self.display().serialiser().radix
    }

    /// How the person writes numbers: their radix and digit group
    /// separator.
    pub(crate) fn notation(&self) -> Notation {
        let serialiser = self.display().serialiser();
        Notation {
            radix: serialiser.radix,
            separator: serialiser.separator,
        }
    }

    /// Says a failure of the program's own on the status line, as a
    /// financial calculation's failure is said; the next edit ends it.
    pub(crate) fn set_failure(&mut self, failure: Text) {
        self.failure = Some(failure);
    }

    /// The separator of digit groups.
    pub(crate) fn thousands_separator(&self) -> char {
        self.display().serialiser().group_separator()
    }

    /// A number written as the display writes it, in a base.
    pub(crate) fn written(&self, number: &Number, base: u32) -> String {
        let mut serialiser = self.display().serialiser().clone();
        serialiser.base = base;
        serialiser.representation_base = base;
        write(&serialiser, number)
    }

    /// A number shown as the display shows it, in a base and a form: the
    /// form where the number offers it, else the decimal, and marked where
    /// its text is not its value; zero, exactly, where it cannot be.
    pub(crate) fn shown(&self, number: &Number, base: u32, form: Form) -> Shown {
        self.display().shown_in_base(number, base, form)
    }

    /// The forms a number offers as the display shows it, in a base.
    pub(crate) fn forms_of(&self, number: &Number, base: u32) -> Vec<Form> {
        self.display().forms_in_base(number, base)
    }

    /// The forms the display's result can be switched between; none where
    /// the display shows no result.
    pub(crate) fn forms(&self) -> Vec<Form> {
        self.display().forms()
    }

    /// The form the display shows its answer in.
    pub(crate) fn form(&self) -> Form {
        self.display().form()
    }

    /// Whether the display shows a result whose text is not its value.
    pub(crate) fn is_approximate(&self) -> bool {
        self.display().is_approximate()
    }

    /// Switches the display's result to its next form.
    pub(crate) fn switch_form(&mut self) {
        self.display_mut().switch_form();
    }

    /// A number written in the fixed format, at the accuracy, in a base.
    pub(crate) fn written_fixed(&self, number: &Number, base: u32) -> String {
        write(&self.fixed(base), number)
    }

    /// An angle written as degrees, minutes and seconds, in the fixed
    /// format or the display's.
    pub(crate) fn written_dms(&self, number: &Number, fixed: bool) -> String {
        let serialiser = if fixed {
            self.fixed(10)
        } else {
            self.display().serialiser().clone()
        };
        write_dms(&serialiser, number, Limits::interactive())
    }

    /// The display's serialiser in the fixed format and a base.
    fn fixed(&self, base: u32) -> Serialiser {
        let mut serialiser = self.display().serialiser().clone();
        serialiser.format = Format::Fixed;
        serialiser.base = base;
        serialiser.representation_base = base;
        serialiser
    }

    /// Inserts text.
    pub(crate) fn insert(&mut self, text: &str) {
        self.display_mut().insert(text);
    }

    /// Inserts a digit.
    pub(crate) fn insert_digit(&mut self, digit: u32) {
        self.display_mut().insert_digit(digit);
    }

    /// Inserts brackets.
    pub(crate) fn insert_brackets(&mut self, opening: char, closing: char) {
        self.display_mut().insert_brackets(opening, closing);
    }

    /// Inserts a letter or a name.
    pub(crate) fn insert_alpha(&mut self, text: &str) {
        self.display_mut().insert_alpha(text);
    }

    /// Inserts a function's name; `force_brackets` its brackets too, as the
    /// popover does.
    pub(crate) fn insert_function(&mut self, name: &str, force_brackets: bool) {
        self.display_mut().insert_function(name, force_brackets);
    }

    /// Inserts a symbol before or after the selection.
    pub(crate) fn insert_symbol(&mut self, symbol: &str, after: bool) {
        self.display_mut().insert_symbol(symbol, after);
    }

    /// Inserts a power of a base.
    pub(crate) fn insert_exponent(&mut self, base: &str) {
        self.display_mut().insert_exponent(base);
    }

    /// Inserts the radix.
    pub(crate) fn insert_numeric_point(&mut self) {
        self.display_mut().insert_numeric_point();
    }

    /// Inserts a minus.
    pub(crate) fn insert_subtract(&mut self) {
        self.display_mut().insert_subtract();
    }

    /// Squares.
    pub(crate) fn insert_square(&mut self) {
        self.display_mut().insert_square();
    }

    /// Inserts a root.
    pub(crate) fn insert_nth_root(&mut self) {
        self.display_mut().insert_nth_root();
    }

    /// Inserts a logarithm.
    pub(crate) fn insert_logarithm(&mut self) {
        self.display_mut().insert_logarithm();
    }

    /// Inserts a number.
    pub(crate) fn insert_number(&mut self, number: &Number) {
        self.display_mut().insert_number(number);
    }

    /// Replaces the display with a text.
    pub(crate) fn set_text(&mut self, text: &str) {
        self.display_mut().set(text);
    }

    /// Ends a superscript or subscript after spaces.
    pub(crate) fn remove_trailing_spaces(&mut self) {
        self.display_mut().remove_trailing_spaces();
    }

    /// Deletes before the cursor.
    pub(crate) fn backspace(&mut self) {
        self.display_mut().backspace();
    }

    /// Undoes.
    pub(crate) fn undo(&mut self) {
        self.display_mut().undo();
    }

    /// Redoes.
    pub(crate) fn redo(&mut self) {
        self.display_mut().redo();
    }

    /// Flips a bit, counted from the most significant of 64.
    pub(crate) fn toggle_bit(&mut self, bit: u32) {
        self.display_mut().toggle_bit(bit);
    }

    /// Stores the display's number in a variable; an expression is solved
    /// first, and its answer stored (upstream's `store_variable_cb`).
    /// Whether a solve must run for it.
    pub(crate) fn store(&mut self, name: &str) -> bool {
        // An empty display is the number zero: only an expression has no
        // number yet.
        if let Some(value) = self.number() {
            self.apply(Effect::Assignment {
                name: name.to_owned(),
                value,
            });
            false
        } else {
            self.pending = Some(name.to_owned());
            true
        }
    }

    /// Empties the display, ending a running solve or financial
    /// calculation.
    pub(crate) fn clear(&mut self) {
        self.pending = None;
        self.cancel_financing();
        self.session.clear();
    }

    /// Cancels the running financial calculation.
    fn cancel_financing(&mut self) {
        // Ordering: Relaxed -- a cancel flag that publishes no data: the calculation that
        // polls it (`Budget::check`) only stops, reading nothing written here before it.
        self.financing
            .take()
            .iter()
            .for_each(|(_, cancelled)| cancelled.store(true, Ordering::Relaxed));
    }

    /// The text to copy.
    pub(crate) fn copied(&self) -> String {
        self.display().copy_text()
    }

    /// Pastes text: a paste that would leave an expression longer than an
    /// evaluation reads is refused, as typing and a drop are (the model's
    /// `editor::bound`).
    pub(crate) fn paste(&mut self, text: &str) {
        self.display_mut().paste(text);
    }

    /// Whether a solve or a financial calculation runs.
    pub(crate) fn is_solving(&self) -> bool {
        self.session.is_solving() || self.financing.is_some()
    }

    /// Starts a solve: the job to run, where there is one, its `rand`
    /// drawing from a stream seeded from the kernel's randomness.
    pub(crate) fn solve(&mut self) -> Option<Job> {
        self.solve_drawing(RandomStream::from_system)
    }

    /// [`Editor::solve`] with its stream drawn by `random` where a job
    /// starts; where the kernel answered none, said in the journal, and the
    /// status says the calculation failed, as for a solve's failed thread
    /// -- the equation kept, for nothing of it was evaluated.
    fn solve_drawing(
        &mut self,
        random: impl FnOnce() -> Result<RandomStream, Errno>,
    ) -> Option<Job> {
        let job = match self.names.solve(&mut self.session, random) {
            Ok(job) => job,
            Err(error) => {
                atomos_journal::say(
                    Priority::Error,
                    &CALCULATOR_RANDOMNESS_NOT_DRAWN,
                    format_args!(
                        "a solve's random numbers could not be drawn: {}",
                        atomos_desktop_kit::journal::said(&error)
                    ),
                );
                self.set_failure(Text::of(messages::CALCULATION_FAILED));
                None
            }
        };
        if job.is_none() {
            self.pending = None;
        }
        job
    }

    /// Starts a factorisation.
    pub(crate) fn factorise(&mut self) -> Option<Job> {
        self.session.factorise()
    }

    /// Says "Calculating", where a solve still runs.
    pub(crate) fn calculating(&mut self) {
        self.session.show_progress();
    }

    /// Takes in what a job's thread came to: its outcome, or its panic,
    /// which is said in the journal and ends the solve with the display
    /// empty and a status.
    pub(crate) fn joined(
        &mut self,
        outcome: Result<Outcome, Panicked>,
    ) -> (Option<Answer>, Option<Job>) {
        match outcome {
            Ok(outcome) => self.solved(outcome),
            Err(error) => {
                atomos_journal::say(
                    Priority::Error,
                    &APP_WORK_PANICKED,
                    format_args!(
                        "a solve failed: {}",
                        atomos_desktop_kit::journal::said(&error)
                    ),
                );
                self.clear();
                self.set_failure(Text::of(messages::CALCULATION_FAILED));
                (None, None)
            }
        }
    }

    /// Takes a job's outcome in: the assignment or definition it asked for
    /// is applied, a variable waiting for the answer gets it, and the answer
    /// and the next job are handed back.
    pub(crate) fn solved(&mut self, outcome: Outcome) -> (Option<Answer>, Option<Job>) {
        let Finished {
            effect,
            history,
            job,
        } = self.session.finish(outcome);
        let refused = effect.is_some_and(|effect| !self.apply(effect));
        let answer = history.filter(|_| !refused).map(|entry| Answer {
            equation: entry.equation,
            number: entry.answer,
            base: entry.representation_base,
            form: entry.form,
            solve: entry.solve,
        });
        if job.is_none() {
            let pending = self.pending.take();
            if let (Some(name), Some(answer)) = (pending, &answer) {
                let _ = self.apply(Effect::Assignment {
                    name,
                    value: answer.number.clone(),
                });
            }
        }
        (answer, job)
    }

    /// Applies what a solve or the variables popover asked to change;
    /// whether it was taken. A definition the scope refuses -- it would
    /// call itself -- says why on the status line, and is no answer.
    fn apply(&mut self, effect: Effect) -> bool {
        match effect {
            Effect::Assignment { name, value } => {
                self.names.assign(&name, value);
                true
            }
            Effect::Definition(function) => match self.names.define(function) {
                Ok(()) => true,
                Err(error) => {
                    self.set_failure(error.text);
                    false
                }
            },
        }
    }

    /// Starts a financial calculation (`do_finc_expression`), ending one
    /// that runs: the calculation to run.
    pub(crate) fn financial(
        &mut self,
        calculation: Calculation,
        arguments: Vec<Number>,
    ) -> Financing {
        self.cancel_financing();
        self.calculations += 1;
        let cancelled = Arc::new(AtomicBool::new(false));
        self.financing = Some((self.calculations, cancelled.clone()));
        Financing {
            number: self.calculations,
            calculation,
            arguments,
            cancelled,
        }
    }

    /// Takes a financial calculation's result in: the display's number,
    /// or its failure under it. A panicked calculation is said in the
    /// journal and leaves a status; the result of one the display no longer
    /// waits for changes nothing.
    pub(crate) fn financed(
        &mut self,
        number: u64,
        result: Result<Result<Number, Error>, Panicked>,
    ) {
        if self
            .financing
            .as_ref()
            .is_none_or(|(running, _)| *running != number)
        {
            return;
        }
        self.financing = None;
        match result {
            Ok(Ok(value)) => self.display_mut().set_number(&value),
            Ok(Err(error)) => self.set_failure(error.text),
            Err(error) => {
                atomos_journal::say(
                    Priority::Error,
                    &APP_WORK_PANICKED,
                    format_args!(
                        "a financial calculation failed: {}",
                        atomos_desktop_kit::journal::said(&error)
                    ),
                );
                self.set_failure(Text::of(messages::CALCULATION_FAILED));
            }
        }
    }

    /// The workspace's names the editor solves with.
    pub(crate) fn names(&self) -> Names {
        self.names.clone()
    }

    /// The person's functions' definitions.
    pub(crate) fn user_functions(&self) -> Vec<Definition> {
        self.names.user_functions()
    }

    /// Deletes a function of the person's.
    pub(crate) fn delete_function(&mut self, name: &str) {
        self.names.delete_function(name);
    }

    /// Whether a name is a variable or a constant.
    pub(crate) fn is_variable_or_constant(&self, name: &str) -> bool {
        self.names.is_variable_or_constant(name)
    }

    /// Whether a name is a built-in function's.
    pub(crate) fn is_built_in_function(&self, name: &str) -> bool {
        self.names.is_built_in_function(name)
    }

    /// Whether a name calls a function.
    pub(crate) fn is_function(&self, name: &str) -> bool {
        self.names.is_function(name)
    }

    /// The last answer.
    pub(crate) fn answer(&self) -> Number {
        self.display().answer().clone()
    }

    /// The solve whose answer the display shows as its result.
    pub(crate) fn shown_solve(&self) -> Option<u64> {
        self.display().shown_solve()
    }

    /// The person's variables, by name.
    pub(crate) fn variables(&self) -> Vec<(String, Number)> {
        self.names.variables()
    }

    /// Deletes a variable.
    pub(crate) fn delete_variable(&mut self, name: &str) {
        self.names.delete_variable(name);
    }

    /// The functions a typed prefix begins, each with what the completion
    /// says of it.
    pub(crate) fn function_completions(&self, typed: &str) -> Vec<(String, String)> {
        self.names.function_completions(typed)
    }

    /// The variables a typed prefix begins, with their values.
    pub(crate) fn variable_completions(&self, typed: &str) -> Vec<(String, Number)> {
        self.names.variable_completions(typed)
    }

    /// The equation as an evaluation reads it.
    pub(crate) fn expression(&self) -> String {
        self.display().equation()
    }
}

/// Whether a name is a constant's.
pub(crate) fn is_constant(name: &str) -> bool {
    constants::is_constant(name)
}

/// A session of an empty display at `settings`, writing numbers in the
/// locale's radix and digit group separator, as the C library holds them
/// (upstream's `nl_langinfo`, read by the kit); the serialiser's own
/// separator where the locale groups no digits.
fn session(settings: Settings) -> Session {
    let mut serialiser = Serialiser::new(Format::Automatic, settings.base, 9);
    serialiser.radix = atomos_desktop_kit::numbers::radix();
    serialiser.separator =
        atomos_desktop_kit::numbers::group_separator().unwrap_or(serialiser.separator);
    Session::new(editor::Editor::new(settings, serialiser))
}

/// A number written, or zero where it cannot be.
fn write(serialiser: &Serialiser, number: &Number) -> String {
    write_within(serialiser, number, Limits::interactive())
}

/// A number written within `limits`, or zero where it cannot be.
fn write_within(serialiser: &Serialiser, number: &Number, limits: Limits) -> String {
    serialiser
        .write(number, &mut Budget::new(limits))
        .unwrap_or_else(|_| serialiser.zero())
}

/// A number written in degrees, minutes and seconds within `limits`, or
/// zero where it cannot be.
fn write_dms(serialiser: &Serialiser, number: &Number, limits: Limits) -> String {
    serialiser
        .write_dms(number, &mut Budget::new(limits))
        .unwrap_or_else(|_| serialiser.zero())
}

#[cfg(test)]
mod tests {
    use atomos_calculator_model::text;

    use super::{
        Calculation, Editor, Errno, Format, Limits, Names, Number, Panicked, Serialiser, Settings,
        messages, write_dms, write_within,
    };

    #[test]
    fn a_number_beyond_the_limits_is_written_as_zero() {
        let serialiser = Serialiser::new(Format::Fixed, 10, 9);
        let number = Number::integer(atomos_calculator_model::number::DEFAULT_PRECISION, 12_345);
        let none = Limits {
            output_digits: 1,
            ..Limits::interactive()
        };
        assert_eq!(
            write_within(&serialiser, &number, Limits::interactive()),
            "12345"
        );
        assert_eq!(write_within(&serialiser, &number, none), serialiser.zero());
        assert_eq!(write_dms(&serialiser, &number, none), serialiser.zero());
    }

    /// A panic, as a task's thread hands it back.
    fn panicked() -> Panicked {
        Panicked::from(Box::new("lost") as Box<dyn std::any::Any + Send>)
    }

    #[test]
    fn a_panicked_solve_empties_the_display_and_says_so() {
        let mut editor = Editor::new(Names::new(Settings::default()));
        editor.set_text("1+1");
        let job = editor.solve();
        assert!(job.is_some() && editor.is_solving());
        let (answer, next) = editor.joined(Err(panicked()));
        assert!(answer.is_none() && next.is_none());
        assert!(!editor.is_solving());
        assert_eq!(editor.text(), "");
        assert_eq!(
            editor.status().map(|status| status.message),
            Some(messages::CALCULATION_FAILED)
        );
    }

    #[test]
    fn a_solve_the_kernel_s_randomness_was_refused_to_starts_nothing_and_says_so() {
        let mut editor = Editor::new(Names::new(Settings::default()));
        assert!(editor.solve_drawing(|| Err(Errno::NOSYS)).is_none());
        assert!(
            editor.status().is_none(),
            "an empty display asks for no stream"
        );
        editor.set_text("1+1");
        assert!(editor.solve_drawing(|| Err(Errno::NOSYS)).is_none());
        assert!(!editor.is_solving());
        assert_eq!(editor.text(), "1+1");
        assert_eq!(
            editor.status().map(|status| status.message),
            Some(messages::CALCULATION_FAILED)
        );
    }

    #[test]
    fn a_financial_result_is_taken_only_while_awaited() {
        let mut editor = Editor::new(Names::new(Settings::default()));
        let precision = atomos_calculator_model::number::DEFAULT_PRECISION;
        let arguments = vec![
            Number::integer(precision, 100),
            Number::integer(precision, 10),
        ];
        let cleared = editor.financial(Calculation::StraightLineDepreciation, arguments.clone());
        editor.clear();
        assert!(!editor.is_solving());
        editor.financed(cleared.number(), Ok(Ok(Number::integer(precision, 9))));
        assert_eq!(editor.text(), "");
        let failed = editor.financial(Calculation::StraightLineDepreciation, arguments);
        assert!(editor.is_solving());
        editor.financed(failed.number(), Err(panicked()));
        assert!(!editor.is_solving());
        assert_eq!(
            editor.status().map(|status| status.message),
            Some(messages::CALCULATION_FAILED)
        );
    }

    #[test]
    fn every_way_in_is_bounded_by_what_an_evaluation_reads() {
        // Requirement: a paste, a drop and typing are bounded alike by the
        // evaluation's input_characters (archreview-r31 R31-10). Technique:
        // boundary values, the bound and one past it. Oracle:
        // Limits::interactive() and the evaluation's own message.
        let bound = Limits::interactive().input_characters;
        let mut editor = Editor::new(Names::new(Settings::default()));
        editor.place(0, None);
        editor.paste(&"1".repeat(bound + 1));
        assert_eq!(editor.text(), "");
        assert_eq!(
            editor.status().map(|status| status.message),
            Some(text::EXPRESSION_TOO_LONG)
        );
        editor.type_text(0, &"2".repeat(bound - 1));
        assert_eq!(editor.status(), None);
        editor.type_text(0, "34");
        assert_eq!(
            editor.text().chars().filter(char::is_ascii_digit).count(),
            bound - 1
        );
        assert_eq!(
            editor.status().map(|status| status.message),
            Some(text::EXPRESSION_TOO_LONG)
        );
        editor.type_text(0, "3");
        assert_eq!(editor.status(), None);
        assert!(editor.text().starts_with('3'));
    }
}
