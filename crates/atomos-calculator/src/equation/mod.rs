// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `lib/math-equation.vala`; ported to Rust, the buffer half of it,
//! the engine's editor the one truth and a solve bounded and cancellable.
//!
//! The equation the display edits: the engine's editor (its text, cursor,
//! answer and undo history) mirrored into the `GtkSourceView` buffer the
//! display shows, and the solves it starts (GNOME Calculator's
//! `MathEquation`, `lib/math-equation.vala`, whose logic the engine took
//! over; this is the buffer half of it).
//!
//! The editor is the one truth. A key, a button or typing in the display
//! is an edit of the editor at the buffer's cursor; the buffer is then
//! rewritten from the editor, its own signals held off meanwhile
//! (the subclass's `mirroring`).
//!
//! A solve runs off the main thread, on [`gio::spawn_blocking`], bounded by
//! the engine's budget: a cancel flag that clearing and closing the window
//! set, and no deadline (the person ends a long solve by clearing it, as
//! upstream). Its outcome comes back to the main context, where the
//! engine's session takes it in -- or drops it, where the solve was
//! cleared; a solve whose thread panicked is said in the journal, and
//! leaves the display empty with a status. "Calculating" shows after
//! 100 ms, as upstream. A financial calculation runs the same way.

mod bits;
mod imp;

use std::cell::Cell;
use std::rc::Rc;

use adw::prelude::*;
use atomos_calculator_model::form::{Form, OVERLINE, Shown};
use atomos_calculator_model::number::Number;
use atomos_calculator_model::session::{Outcome, PROGRESS_DELAY};
use atomos_calculator_model::text::Text;
use atomos_calculator_model::units::value::Notation;
use atomos_journal::Journal;
use atomos_journal::message::calculator::CALCULATOR_CLIPBOARD_NOT_READ;
use gtk::subclass::prelude::*;
use sourceview5::prelude::*;

use crate::engine::{Editor, Job};
use crate::messages;
use crate::names::Names;
use crate::task::joined;

/// Whether typed digits are superscripts (an exponent) or subscripts (a
/// logarithm's base).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, glib::Enum)]
#[enum_type(name = "AtomosCalculatorNumberMode")]
pub enum NumberMode {
    /// Digits as they are.
    #[default]
    Normal,
    /// Digits raised.
    Superscript,
    /// Digits lowered.
    Subscript,
}

/// A solve's answer, for the history.
#[derive(Debug, Clone, glib::Boxed)]
#[boxed_type(name = "AtomosCalculatorAnswer")]
pub struct Answer {
    /// The equation as the person wrote it.
    pub equation: String,
    /// The answer.
    pub number: Number,
    /// The base the answer is written in.
    pub base: u32,
    /// The form the display shows the answer in first (Q-601).
    pub form: Form,
    /// The solve's number among the display's solves, by which the
    /// display's result names its calculation (Q-601).
    pub solve: u64,
}

glib::wrapper! {
    /// The equation the display edits.
    pub struct Equation(ObjectSubclass<imp::Equation>);
}

impl Equation {
    /// An empty equation, solving with `names`.
    #[must_use]
    pub fn new(names: &Names) -> Self {
        let equation: Self = glib::Object::new();
        equation.imp().editor.replace(Editor::new(names.clone()));
        equation.made();
        equation
    }

    /// The buffer the display shows.
    #[must_use]
    pub fn buffer(&self) -> sourceview5::Buffer {
        self.imp()
            .buffer
            .get_or_init(sourceview5::Buffer::default)
            .clone()
    }

    /// Makes the buffer, its answer tag, and the handlers that turn typing
    /// into edits.
    fn made(&self) {
        let buffer = self.buffer();
        buffer.set_enable_undo(false);
        buffer.set_highlight_matching_brackets(true);
        let imp = self.imp();
        for tag in [&imp.ans_tag, &imp.period_tag, &imp.overline_tag] {
            buffer.tag_table().add(tag);
        }
        buffer.connect_insert_text(glib::clone!(
            #[weak(rename_to = equation)]
            self,
            move |buffer, place, text| {
                if equation.imp().mirroring.get() {
                    return;
                }
                buffer.stop_signal_emission_by_name("insert-text");
                let offset = usize::try_from(place.offset()).unwrap_or(0);
                equation.edit(|editor| editor.type_text(offset, text));
            }
        ));
        buffer.connect_delete_range(glib::clone!(
            #[weak(rename_to = equation)]
            self,
            move |buffer, start, end| {
                if equation.imp().mirroring.get() {
                    return;
                }
                buffer.stop_signal_emission_by_name("delete-range");
                let start = usize::try_from(start.offset()).unwrap_or(0);
                let end = usize::try_from(end.offset()).unwrap_or(0);
                equation.edit(|editor| editor.delete_range(start..end));
            }
        ));
        let styles = adw::StyleManager::default();
        self.follow_style(&styles);
        let handler = styles.connect_dark_notify(glib::clone!(
            #[weak(rename_to = equation)]
            self,
            move |styles| equation.follow_style(styles)
        ));
        self.imp().style_handler.replace(Some(handler));
        self.reformatted();
    }

    /// Takes the style scheme of the light or the dark style, as upstream.
    fn follow_style(&self, styles: &adw::StyleManager) {
        let scheme = if styles.is_dark() {
            "Classic-dark"
        } else {
            "Classic"
        };
        let scheme = sourceview5::StyleSchemeManager::default().scheme(scheme);
        self.buffer().set_style_scheme(scheme.as_ref());
    }

    /// Runs an edit of the editor at the buffer's cursor and selection, then
    /// shows its outcome.
    fn edit(&self, edit: impl FnOnce(&mut Editor)) {
        let buffer = self.buffer();
        let cursor = buffer.iter_at_mark(&buffer.get_insert());
        let selection = buffer
            .selection_bounds()
            .map(|(start, end)| offset(&start)..offset(&end));
        {
            let mut editor = self.imp().editor().borrow_mut();
            editor.place(offset(&cursor), selection);
            edit(&mut editor);
        }
        self.mirror();
    }

    /// Rewrites the buffer from the editor: its text, cursor, selection, the
    /// answer's bold, a recurring decimal's period overlined (Q-601) and the
    /// failure's span, and the properties that follow.
    fn mirror(&self) {
        let imp = self.imp();
        let buffer = self.buffer();
        let editor = imp.editor().borrow();
        imp.mirroring.set(true);
        let text = editor.text();
        if buffer.text(&buffer.start_iter(), &buffer.end_iter(), false) != text {
            buffer.set_text(&text);
        }
        {
            let tag = &imp.ans_tag;
            buffer.remove_tag(tag, &buffer.start_iter(), &buffer.end_iter());
            if let Some(ans) = editor.ans() {
                buffer.apply_tag(
                    tag,
                    &iter_at(&buffer, ans.start),
                    &iter_at(&buffer, ans.end),
                );
            }
        }
        for tag in [&imp.period_tag, &imp.overline_tag] {
            buffer.remove_tag(tag, &buffer.start_iter(), &buffer.end_iter());
        }
        for (place, _) in text
            .chars()
            .enumerate()
            .filter(|(_, character)| *character == OVERLINE)
        {
            let tagged = |tag, start| {
                buffer.apply_tag(tag, &iter_at(&buffer, start), &iter_at(&buffer, start + 1));
            };
            tagged(&imp.overline_tag, place);
            tagged(&imp.period_tag, place.saturating_sub(1));
        }
        match editor.error_span() {
            Some(span) => {
                buffer.select_range(&iter_at(&buffer, span.start), &iter_at(&buffer, span.end));
            }
            None => match editor.selection() {
                Some(selection) => {
                    buffer.select_range(
                        &iter_at(&buffer, selection.end),
                        &iter_at(&buffer, selection.start),
                    );
                }
                None => buffer.place_cursor(&iter_at(&buffer, editor.cursor())),
            },
        }
        imp.mirroring.set(false);
        let status = editor
            .status()
            .map_or_else(String::new, |text| messages::text(&text));
        let (can_undo, can_redo, mode) =
            (editor.can_undo(), editor.can_redo(), editor.number_mode());
        drop(editor);
        if *imp.status.borrow() != status {
            imp.status.replace(status);
            self.notify_status();
        }
        if imp.can_undo.replace(can_undo) != can_undo {
            self.notify_can_undo();
        }
        if imp.can_redo.replace(can_redo) != can_redo {
            self.notify_can_redo();
        }
        if imp.number_mode.replace(mode) != mode {
            self.notify_number_mode();
        }
        let shown = imp.editor().borrow().text();
        if *imp.display.borrow() != shown {
            imp.display.replace(shown);
            self.notify_display();
        }
        self.follow_form();
        self.follow_bits();
    }

    /// Follows the display's result into the properties of its form: its
    /// marker, whether it can be switched, and what to.
    fn follow_form(&self) {
        let imp = self.imp();
        let (approximate, forms, form) = {
            let editor = imp.editor().borrow();
            (editor.is_approximate(), editor.forms(), editor.form())
        };
        let switchable = forms.len() > 1;
        let label = if switchable {
            messages::switch_label(form.next(&forms))
        } else {
            String::new()
        };
        if imp.approximate.replace(approximate) != approximate {
            self.notify_approximate();
        }
        if *imp.switch_label.borrow() != label {
            imp.switch_label.replace(label);
            self.notify_switch_label();
        }
        if imp.switchable.replace(switchable) != switchable {
            self.notify_switchable();
        }
    }

    /// Computes the display's number's bits and its other bases, for the
    /// programming mode's keys and status line (upstream's
    /// `update_bit_panel`, which the panel ran).
    fn follow_bits(&self) {
        let imp = self.imp();
        let size = imp.word_size.get();
        let number = self.number().filter(|number| !number.is_complex());
        let shown = number
            .as_ref()
            .and_then(|number| bits::bits_of(number, size));
        let plain = !self.is_empty() && !self.is_sign_radix();
        let label = match (shown, number) {
            (Some((bits, false)), Some(number)) if plain => {
                bits::base_label(bits, number.is_negative(), imp.number_base.get())
            }
            _ => String::new(),
        };
        // Bits there are not keep the keys as they were, as upstream.
        if let Some((bits, float)) = shown {
            if imp.bits.replace(bits) != bits {
                self.notify_bits();
            }
            if imp.float_bits.replace(float) != float {
                self.notify_float_bits();
            }
        }
        if imp.has_bits.replace(shown.is_some()) != shown.is_some() {
            self.notify_has_bits();
        }
        if *imp.base_label.borrow() != label {
            imp.base_label.replace(label);
            self.notify_base_label();
        }
    }

    /// Hands the editor the way numbers are written and read, and shows the
    /// display written anew.
    fn reformatted(&self) {
        let imp = self.imp();
        imp.editor()
            .borrow_mut()
            .set_options(&crate::engine::Options {
                format: imp.number_format.get(),
                accuracy: imp.accuracy.get(),
                show_thousands: imp.show_thousands.get(),
                show_zeroes: imp.show_zeroes.get(),
                angle_units: imp.angle_units.get().unit(),
                word_size: imp.word_size.get(),
                base: imp.number_base.get(),
                precision: imp.precision.get(),
            });
        self.mirror();
        self.emit_by_name::<()>("reformatted", &[]);
    }

    /// Hands the editor the word size, which masks the display's number to
    /// it, as upstream (`math-equation.vala:73`).
    fn word_size_changed(&self) {
        self.reformatted();
    }

    /// Calls `listener` each time the way numbers are written changes.
    pub fn connect_reformatted(&self, listener: impl Fn() + 'static) {
        self.connect_closure(
            "reformatted",
            false,
            glib::closure_local!(move |_: Self| listener()),
        );
    }

    /// Calls `listener` with each answer a solve gives.
    pub fn connect_answered(&self, listener: impl Fn(&Answer) + 'static) {
        self.connect_closure(
            "answered",
            false,
            glib::closure_local!(move |_: Self, answer: Answer| listener(&answer)),
        );
    }

    /// The display's number, if it holds one.
    #[must_use]
    pub fn number(&self) -> Option<Number> {
        self.imp().editor().borrow().number()
    }

    /// Whether the display is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.imp().editor().borrow().text().is_empty()
    }

    /// Whether the display holds only a sign or a radix.
    #[must_use]
    pub fn is_sign_radix(&self) -> bool {
        self.imp().editor().borrow().is_sign_radix()
    }

    /// Whether part of the display is selected.
    #[must_use]
    pub fn has_selection(&self) -> bool {
        self.buffer().has_selection()
    }

    /// The selected text, or the whole display where nothing is selected.
    #[must_use]
    pub fn selected_or_whole(&self) -> String {
        let buffer = self.buffer();
        let (start, end) = buffer.selection_bounds().unwrap_or_else(|| buffer.bounds());
        buffer.text(&start, &end, false).into()
    }

    /// The equation as the engine reads it: the answer as `_`, without
    /// thousands separators, with `.` as the radix.
    #[must_use]
    pub fn expression(&self) -> String {
        self.imp().editor().borrow().expression()
    }

    /// The workspace's names the equation solves with.
    #[must_use]
    pub fn names(&self) -> Names {
        self.imp().editor().borrow().names()
    }

    /// The names of the person's variables.
    #[must_use]
    pub fn variable_names(&self) -> Vec<String> {
        self.imp()
            .editor()
            .borrow()
            .variables()
            .into_iter()
            .map(|(name, _)| name)
            .collect()
    }

    /// The radix of the person's language.
    #[must_use]
    pub fn radix(&self) -> String {
        self.imp().editor().borrow().radix().to_string()
    }

    /// A number written as the display writes it.
    #[must_use]
    pub fn written(&self, number: &Number, base: u32) -> String {
        self.imp().editor().borrow().written(number, base)
    }

    /// A number shown as the display shows it, in a base and a form where
    /// the number offers it, with its marker.
    #[must_use]
    pub fn shown(&self, number: &Number, base: u32, form: Form) -> Shown {
        self.imp().editor().borrow().shown(number, base, form)
    }

    /// The forms a number offers as the display shows it, in a base
    /// (Q-601): the decimal, and the fractions of an exact rational that is
    /// no integer.
    #[must_use]
    pub fn forms_of(&self, number: &Number, base: u32) -> Vec<Form> {
        self.imp().editor().borrow().forms_of(number, base)
    }

    /// The form the display shows its answer in.
    #[must_use]
    pub fn form(&self) -> Form {
        self.imp().editor().borrow().form()
    }

    /// Switches the display's result to its next form (Q-601), one step of
    /// the history; nothing where it shows no result with forms.
    pub fn switch_form(&self) {
        self.edit(Editor::switch_form);
    }

    /// A number written in the fixed format, at the accuracy, as the
    /// converter's edited entry shows it.
    #[must_use]
    pub fn written_fixed(&self, number: &Number, base: u32) -> String {
        self.imp().editor().borrow().written_fixed(number, base)
    }

    /// A number written as degrees, minutes and seconds.
    #[must_use]
    pub fn written_dms(&self, number: &Number, fixed: bool) -> String {
        self.imp().editor().borrow().written_dms(number, fixed)
    }

    /// How the person writes numbers: their radix and digit group
    /// separator, as a converter's entry is read in.
    pub(crate) fn notation(&self) -> Notation {
        self.imp().editor().borrow().notation()
    }

    /// Says a failure of the display's own that no edit made -- a paste
    /// that found no text -- on its status line; the next edit ends it.
    fn set_failure(&self, failure: Text) {
        self.imp().editor().borrow_mut().set_failure(failure);
        self.mirror();
    }

    /// The thousands separator of the person's language.
    #[must_use]
    pub fn thousands_separator(&self) -> String {
        self.imp()
            .editor()
            .borrow()
            .thousands_separator()
            .to_string()
    }

    /// Calculates a financial calculation off the main thread, and puts
    /// its result in the display, or its failure under it (upstream's
    /// `do_finc_expression`).
    pub fn financial(
        &self,
        calculation: atomos_calculator_model::financial::Calculation,
        arguments: &[Number],
    ) {
        let financing = self
            .imp()
            .editor()
            .borrow_mut()
            .financial(calculation, arguments.to_vec());
        self.follow_solve();
        let number = financing.number();
        let result = gio::spawn_blocking(move || financing.run());
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = equation)]
            self,
            async move {
                let result = joined(result.await);
                equation.edit(|editor| editor.financed(number, result));
                equation.follow_solve();
            }
        ));
    }

    /// Inserts text at the cursor, as typed.
    pub fn insert(&self, text: &str) {
        self.edit(|editor| editor.insert(text));
    }

    /// Inserts a digit, in the number mode.
    pub fn insert_digit(&self, digit: u32) {
        self.edit(|editor| editor.insert_digit(digit));
    }

    /// Inserts a pair of brackets around the selection, or the cursor.
    pub fn insert_brackets(&self, opening: char, closing: char) {
        self.edit(|editor| editor.insert_brackets(opening, closing));
    }

    /// Inserts a letter (a hexadecimal digit or a name).
    pub fn insert_alpha(&self, text: &str) {
        self.edit(|editor| editor.insert_alpha(text));
    }

    /// Inserts a function's name, around the selection, as its key does.
    pub fn insert_function(&self, name: &str) {
        self.edit(|editor| editor.insert_function(name, false));
    }

    /// Inserts a symbol before or after the selection.
    pub fn insert_symbol(&self, symbol: &str, after: bool) {
        self.edit(|editor| editor.insert_symbol(symbol, after));
    }

    /// Inserts a power of `base`, the number mode then superscript.
    pub fn insert_exponent(&self, base: &str) {
        self.edit(|editor| editor.insert_exponent(base));
    }

    /// Inserts the radix.
    pub fn insert_numeric_point(&self) {
        self.edit(Editor::insert_numeric_point);
    }

    /// Inserts a minus: a superscript one after an exponent.
    pub fn insert_subtract(&self) {
        self.edit(Editor::insert_subtract);
    }

    /// Squares the selection, or what is before the cursor.
    pub fn insert_square(&self) {
        self.edit(Editor::insert_square);
    }

    /// Inserts a root of a degree typed next.
    pub fn insert_nth_root(&self) {
        self.edit(Editor::insert_nth_root);
    }

    /// Inserts a logarithm of a base typed next.
    pub fn insert_logarithm(&self) {
        self.edit(Editor::insert_logarithm);
    }

    /// Inserts a number, written as the display writes it.
    pub fn insert_number(&self, number: &Number) {
        self.edit(|editor| editor.insert_number(number));
    }

    /// Inserts a function's name and its brackets, as the functions
    /// popover does.
    pub fn insert_function_called(&self, name: &str) {
        self.edit(|editor| editor.insert_function(name, true));
    }

    /// Inserts a history entry's answer at the cursor, as upstream's
    /// `insert_selected`.
    pub fn insert_selected(&self, text: &str) {
        self.edit(|editor| editor.insert(text));
    }

    /// Replaces the display with a text.
    pub fn set_text(&self, text: &str) {
        self.edit(|editor| editor.set_text(text));
    }

    /// Ends the number mode's superscript or subscript where the cursor is
    /// after spaces.
    pub fn remove_trailing_spaces(&self) {
        self.edit(Editor::remove_trailing_spaces);
    }

    /// Deletes before the cursor, or the selection.
    pub fn backspace(&self) {
        self.edit(Editor::backspace);
    }

    /// Undoes the last edit.
    pub fn undo(&self) {
        self.edit(Editor::undo);
    }

    /// Redoes the last undone edit.
    pub fn redo(&self) {
        self.edit(Editor::redo);
    }

    /// Flips a bit of the display's integer.
    pub fn toggle_bit(&self, bit: u32) {
        self.edit(|editor| editor.toggle_bit(bit));
    }

    /// Stores the display's number in a variable.
    pub fn store(&self, name: &str) {
        let mut solve = false;
        self.edit(|editor| solve = editor.store(name));
        if solve {
            self.solve();
        }
    }

    /// Empties the display, ending a running solve.
    pub fn clear(&self) {
        self.edit(Editor::clear);
        self.follow_solve();
    }

    /// Copies the selection, or the whole display, without thousands
    /// separators.
    pub fn copy(&self, clipboard: &gtk::gdk::Clipboard) {
        clipboard.set_text(&self.imp().editor().borrow().copied());
    }

    /// Pastes the clipboard's text at the cursor, its line breaks spaces;
    /// a clipboard that holds no text says so on the status line.
    pub fn paste(&self, clipboard: &gtk::gdk::Clipboard) {
        clipboard.read_text_async(
            gio::Cancellable::NONE,
            glib::clone!(
                #[weak(rename_to = equation)]
                self,
                move |text| match pasted(text, &mut atomos_journal::Process) {
                    Ok(text) => equation.edit(|editor| editor.paste(&text)),
                    Err(failure) => equation.set_failure(failure),
                }
            ),
        );
    }

    /// The editor's variables and functions, for the popovers and the
    /// completion.
    pub(crate) fn with_editor<T>(&self, read: impl FnOnce(&Editor) -> T) -> T {
        read(&self.imp().editor().borrow())
    }

    /// Changes the editor's variables or functions, and shows the outcome.
    pub(crate) fn change(&self, change: impl FnOnce(&mut Editor)) {
        self.edit(change);
    }

    /// Solves the display: its answer replaces it, or its failure shows.
    pub fn solve(&self) {
        if self.in_solve() {
            return;
        }
        let job = self.imp().editor().borrow_mut().solve();
        self.mirror();
        if let Some(job) = job {
            self.run(job);
        }
    }

    /// Factorises the display's integer.
    pub fn factorise(&self) {
        if self.in_solve() {
            return;
        }
        let job = self.imp().editor().borrow_mut().factorise();
        self.mirror();
        if let Some(job) = job {
            self.run(job);
        }
    }

    /// Runs a solve off the main thread, bounded by the engine's budget
    /// and cancelled by clearing, and takes its outcome in on the main
    /// context; "Calculating" shows after the engine's delay.
    fn run(&self, job: Job) {
        self.follow_solve();
        // The delay's source, until it has run.
        let delay = Rc::new(Cell::new(None));
        delay.set(Some(glib::timeout_add_local_once(
            PROGRESS_DELAY,
            glib::clone!(
                #[weak(rename_to = equation)]
                self,
                #[strong]
                delay,
                move || {
                    delay.take();
                    equation.calculating();
                }
            ),
        )));
        let outcome = gio::spawn_blocking(move || job.run());
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = equation)]
            self,
            async move {
                let outcome = outcome.await;
                if let Some(source) = delay.take() {
                    source.remove();
                }
                equation.solved(outcome);
            }
        ));
    }

    /// Says the solve is calculating, if it still runs.
    fn calculating(&self) {
        self.imp().editor().borrow_mut().calculating();
        self.mirror();
    }

    /// Takes a solve's outcome in: its answer to the listeners, its next job
    /// run. A solve whose thread panicked empties the display, is said in
    /// the journal, and leaves a status.
    fn solved(&self, outcome: Result<Outcome, Box<dyn std::any::Any + Send>>) {
        let imp = self.imp();
        let (answer, next) = imp.editor().borrow_mut().joined(joined(outcome));
        self.mirror();
        self.follow_solve();
        if let Some(answer) = answer {
            self.emit_by_name::<()>("answered", &[&answer]);
        }
        if let Some(next) = next {
            self.run(next);
        }
    }

    /// Follows the engine's solving into the property.
    fn follow_solve(&self) {
        let imp = self.imp();
        let solving = imp.editor().borrow().is_solving();
        if imp.in_solve.replace(solving) != solving {
            self.notify_in_solve();
        }
    }

    /// The angle unit after this one, as the angle key steps.
    pub fn step_angle_units(&self) {
        self.set_angle_units(self.angle_units().next());
    }
}

/// The text a clipboard read gave, or the failure to say. GTK gives no text
/// for a clipboard that holds none, and an error for one whose content is
/// no text or could not be transferred; the person is told alike that the
/// clipboard holds no text to paste, and the error's reason goes to
/// `journal`.
pub(crate) fn pasted(
    read: Result<Option<glib::GString>, glib::Error>,
    journal: &mut dyn Journal,
) -> Result<String, Text> {
    match read {
        Ok(Some(text)) => Ok(text.into()),
        Ok(None) => Err(Text::of(messages::CLIPBOARD_WITHOUT_TEXT)),
        Err(error) => {
            journal.say(
                atomos_journal::Priority::Info,
                &CALCULATOR_CLIPBOARD_NOT_READ,
                format_args!(
                    "the clipboard could not be read: {}",
                    atomos_desktop_kit::journal::said(&error)
                ),
            );
            Err(Text::of(messages::CLIPBOARD_WITHOUT_TEXT))
        }
    }
}

/// An iterator's offset in characters.
fn offset(iter: &gtk::TextIter) -> usize {
    usize::try_from(iter.offset()).unwrap_or(0)
}

/// The iterator at an offset in characters.
fn iter_at(buffer: &sourceview5::Buffer, offset: usize) -> gtk::TextIter {
    buffer.iter_at_offset(i32::try_from(offset).unwrap_or(i32::MAX))
}

#[cfg(test)]
mod tests {
    use atomos_calculator_model::text::Text;
    use atomos_journal::message::calculator::CALCULATOR_CLIPBOARD_NOT_READ;
    use atomos_journal::{Priority, Recording};

    use super::pasted;
    use crate::messages;

    #[test]
    fn a_clipboard_read_is_its_text_or_the_failure_to_say() {
        // Requirement: a paste that finds no text is said, never swallowed
        // (archreview-r31 R31-10). Technique: partition of what GDK's read
        // gives: a text, none, an error. Oracle: the text, else the
        // program's one message for a clipboard without text.
        // The error's code, its text withheld, goes to the journal
        // (REQ-SEC-250).
        let mut journal = Recording::default();
        assert_eq!(
            pasted(Ok(Some("12".into())), &mut journal),
            Ok("12".to_owned())
        );
        let without = Err(Text::of(messages::CLIPBOARD_WITHOUT_TEXT));
        assert_eq!(pasted(Ok(None), &mut journal), without);
        assert_eq!(journal.said(), Vec::<&str>::new());
        let failed = glib::Error::new(gio::IOErrorEnum::NotSupported, "no text offered");
        assert_eq!(pasted(Err(failed), &mut journal), without);
        assert_eq!(journal.said(), [CALCULATOR_CLIPBOARD_NOT_READ.id]);
        assert_eq!(journal.entries[0].priority, Priority::Info);
        assert!(
            journal.entries[0]
                .text
                .ends_with("G_IO_ERROR_NOT_SUPPORTED (its text withheld)"),
            "{}",
            journal.entries[0].text
        );
    }
}
