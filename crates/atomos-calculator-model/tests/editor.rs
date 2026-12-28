// SPDX-License-Identifier: GPL-3.0-or-later

//! The display's editing: GNOME Calculator 51.1's lib/math-equation.vala,
//! `MathEquation` without GTK. Upstream has no test of it; each test here
//! derives its expectation from the upstream lines it cites, and the
//! property tests at the end hold what every edit keeps.

use std::time::{Duration, Instant};

use atomos_calculator_model::budget::{Budget, Limits};
use atomos_calculator_model::editor::{CursorGravity, Editor, NumberMode};
use atomos_calculator_model::equation::{Effect, Settings};
use atomos_calculator_model::number::{MAXIMUM_PRECISION, Number};
use atomos_calculator_model::serialiser::{Format, Serialiser};
use atomos_statistics::Sample;
use proptest::prelude::*;

/// An empty display in the C locale's way of writing numbers: `.` and
/// space, no grouping, nine trailing digits, as the program starts.
fn blank_editor() -> Editor {
    Editor::new(
        Settings::default(),
        Serialiser::new(Format::Automatic, 10, 9),
    )
}

/// An empty display that groups digits in threes with a comma.
fn grouping_editor() -> Editor {
    let mut serialiser = Serialiser::new(Format::Automatic, 10, 9);
    serialiser.separator = ',';
    serialiser.show_separators = true;
    Editor::new(Settings::default(), serialiser)
}

/// An empty display in German: `,` the radix, `.` the separator.
fn german_editor() -> Editor {
    let mut serialiser = Serialiser::new(Format::Automatic, 10, 9);
    serialiser.radix = ',';
    serialiser.separator = '.';
    Editor::new(Settings::default(), serialiser)
}

/// A display that `text` was inserted into a character at a time.
fn typed_into(mut editor: Editor, text: &str) -> Editor {
    for character in text.chars() {
        editor.insert(&character.to_string());
    }
    editor
}

/// An integer at the program's precision.
fn whole_number(value: i64) -> Number {
    Number::integer(Settings::default().precision, value)
}

/// The status line in English, empty where it is.
fn status_words(editor: &Editor) -> String {
    editor
        .status()
        .map_or_else(String::new, ToString::to_string)
}

#[test]
fn insert_writes_at_the_cursor() {
    let mut editor = typed_into(blank_editor(), "13");
    editor.place_cursor(1);
    editor.insert("2");
    assert_eq!(editor.display(), "123");
    assert_eq!(editor.cursor(), 2);
}

#[test]
fn insert_replaces_the_selection() {
    let mut editor = typed_into(blank_editor(), "1+2");
    editor.select(3, 1);
    assert_eq!(editor.selection(), Some(1..3));
    editor.insert("\u{d7}");
    assert_eq!(editor.display(), "1\u{d7}");
    assert_eq!(editor.selection(), None);
}

#[test]
fn multiplication_typed_twice_becomes_a_power() {
    // math-equation.vala:886-902.
    let editor = typed_into(blank_editor(), "2\u{d7}\u{d7}");
    assert_eq!(editor.display(), "2^");
}

#[test]
fn greater_than_signs_typed_in_a_row_become_shifts() {
    // math-equation.vala:904-921: `>>` is the shift, `>>>` the unsigned one.
    let editor = typed_into(blank_editor(), "8>>");
    assert_eq!(editor.display(), "8\u{226b}");
    let editor = typed_into(editor, ">");
    assert_eq!(editor.display(), "8\u{22d9}");
}

#[test]
fn less_than_signs_typed_twice_become_a_shift() {
    // math-equation.vala:923-939.
    let editor = typed_into(blank_editor(), "1<<");
    assert_eq!(editor.display(), "1\u{226a}");
}

#[test]
fn rewrites_do_not_apply_over_a_selection() {
    let mut editor = typed_into(blank_editor(), "2\u{d7}3");
    editor.select(3, 2);
    editor.insert("\u{d7}");
    assert_eq!(editor.display(), "2\u{d7}\u{d7}");
}

#[test]
fn a_superscript_minus_follows_only_the_choice_of_superscript() {
    // math-equation.vala:811, :941-943 and :1239-1251.
    let mut editor = blank_editor();
    editor.set_number_mode(NumberMode::Superscript);
    editor.insert_subtract();
    assert_eq!(editor.display(), "\u{207b}");
    assert_eq!(editor.number_mode(), NumberMode::Superscript);
    editor.insert_subtract();
    assert_eq!(editor.display(), "\u{207b}\u{2212}");
    assert_eq!(editor.number_mode(), NumberMode::Normal);
}

#[test]
fn a_superscript_digit_ends_the_superscript_minus() {
    let mut editor = blank_editor();
    editor.set_number_mode(NumberMode::Superscript);
    editor.insert_digit(2);
    assert_eq!(editor.number_mode(), NumberMode::Superscript);
    editor.insert_subtract();
    assert_eq!(editor.display(), "\u{b2}\u{2212}");
}

#[test]
fn ordinary_text_ends_the_number_mode() {
    // math-equation.vala:945-947.
    let mut editor = blank_editor();
    editor.set_number_mode(NumberMode::Subscript);
    editor.insert_digit(3);
    assert_eq!(editor.number_mode(), NumberMode::Subscript);
    editor.insert("+");
    assert_eq!(editor.number_mode(), NumberMode::Normal);
    assert_eq!(editor.display(), "\u{2083}+");
}

#[test]
fn digits_are_written_in_the_number_mode() {
    // math-equation.vala:1164-1178.
    let mut editor = blank_editor();
    editor.insert_digit(7);
    editor.set_number_mode(NumberMode::Superscript);
    editor.insert_digit(7);
    editor.insert_digit(12);
    editor.set_number_mode(NumberMode::Subscript);
    editor.insert_digit(7);
    editor.insert_digit(16);
    assert_eq!(editor.display(), "7\u{2077}C\u{2087}");
}

#[test]
fn the_numeric_point_is_the_locale_radix() {
    let mut editor = typed_into(german_editor(), "1");
    editor.insert_numeric_point();
    let editor = typed_into(editor, "5");
    assert_eq!(editor.display(), "1,5");
    assert_eq!(editor.equation(), "1.5");
    assert_eq!(editor.number().map(|number| number.to_double()), Some(1.5));
}

#[test]
fn a_radix_next_to_no_digit_stays_in_the_equation() {
    // math-equation.vala:778-782.
    let editor = typed_into(german_editor(), "a,b");
    assert_eq!(editor.equation(), "a,b");
}

#[test]
fn inserted_numbers_are_written_by_the_serialiser() {
    let mut editor = blank_editor();
    editor.insert_number(&Number::fraction(Settings::default().precision, 1, 3));
    assert_eq!(editor.display(), "0.333333333");
}

#[test]
fn insert_between_places_the_cursor_by_its_gravity() {
    // math-equation.vala:953-999: the marks' gravities decide.
    let expectations = [
        (CursorGravity::Before, 0),
        (CursorGravity::Start, 1),
        (CursorGravity::End, 3),
        (CursorGravity::After, 4),
    ];
    for (gravity, cursor) in expectations {
        let mut editor = typed_into(blank_editor(), "ab");
        editor.select(2, 0);
        editor.insert_between("(", ")", gravity);
        assert_eq!(editor.display(), "(ab)");
        assert_eq!(editor.cursor(), cursor, "{gravity:?}");
    }
}

#[test]
fn insert_between_without_a_selection_moves_the_start_mark_past_both() {
    // math-equation.vala:964 and :970: the start mark's right gravity
    // carries it past the end text inserted at the same place.
    let mut editor = typed_into(blank_editor(), "ab");
    editor.insert_between("(", ")", CursorGravity::Start);
    assert_eq!(editor.display(), "ab()");
    assert_eq!(editor.cursor(), 4);
}

#[test]
fn brackets_close_what_is_open_before_the_cursor() {
    // math-equation.vala:1001-1035.
    let mut editor = blank_editor();
    editor.insert_brackets('(', ')');
    assert_eq!(editor.display(), "(");
    editor.insert_brackets('(', ')');
    assert_eq!(editor.display(), "((");
    let mut editor = typed_into(blank_editor(), "(1+2");
    editor.insert_brackets('(', ')');
    assert_eq!(editor.display(), "(1+2)");
    editor.insert_brackets('(', ')');
    assert_eq!(editor.display(), "(1+2)(");
}

#[test]
fn brackets_wrap_a_selection() {
    let mut editor = typed_into(blank_editor(), "12");
    editor.select(0, 2);
    editor.insert_brackets('\u{230a}', '\u{230b}');
    assert_eq!(editor.display(), "\u{230a}12\u{230b}");
    assert_eq!(editor.cursor(), 3);
}

#[test]
fn functions_are_spaced_from_a_name_before_them() {
    // math-equation.vala:1037-1061.
    let mut editor = blank_editor();
    editor.insert_function("sin", false);
    assert_eq!(editor.display(), "sin ");
    let mut editor = typed_into(blank_editor(), "x");
    editor.insert_function("cos", false);
    assert_eq!(editor.display(), "x cos ");
}

#[test]
fn functions_take_a_selection_or_forced_brackets() {
    let mut editor = typed_into(blank_editor(), "30");
    editor.select(2, 0);
    editor.insert_function("sin", false);
    assert_eq!(editor.display(), "sin(30)");
    assert_eq!(editor.cursor(), 6);
    let mut editor = blank_editor();
    editor.insert_function("abs", true);
    assert_eq!(editor.display(), "abs()");
    assert_eq!(editor.cursor(), 4);
}

#[test]
fn symbols_apply_to_a_selection_before_or_after_it() {
    // math-equation.vala:1063-1071.
    let mut editor = typed_into(blank_editor(), "5");
    editor.insert_symbol("!", true);
    assert_eq!(editor.display(), "5!");
    let mut editor = typed_into(blank_editor(), "5");
    editor.select(0, 1);
    editor.insert_symbol("!", true);
    assert_eq!(editor.display(), "(5)!");
    assert_eq!(editor.cursor(), 4);
    let mut editor = typed_into(blank_editor(), "5");
    editor.select(0, 1);
    editor.insert_symbol("\u{221a}", false);
    assert_eq!(editor.display(), "\u{221a}(5)");
    assert_eq!(editor.cursor(), 3);
}

#[test]
fn names_are_spaced_from_letters_on_both_sides() {
    // math-equation.vala:1073-1093.
    let mut editor = typed_into(blank_editor(), "ab");
    editor.place_cursor(1);
    editor.insert_alpha("x");
    assert_eq!(editor.display(), "a x b");
    let mut editor = typed_into(blank_editor(), "2");
    editor.insert_alpha("_");
    assert_eq!(editor.display(), "2_");
}

#[test]
fn a_square_is_spaced_from_a_superscript_digit() {
    // math-equation.vala:1100-1130.
    let mut editor = typed_into(blank_editor(), "x");
    editor.insert_square();
    assert_eq!(editor.display(), "x\u{b2}");
    editor.insert_square();
    assert_eq!(editor.display(), "x\u{b2} \u{b2}");
    let mut editor = typed_into(blank_editor(), "x");
    editor.select(0, 1);
    editor.insert_square();
    assert_eq!(editor.display(), "(x)\u{b2}");
    assert_eq!(editor.cursor(), 4);
}

#[test]
fn a_root_leaves_the_cursor_before_it_for_its_degree() {
    // math-equation.vala:1132-1152.
    let mut editor = typed_into(blank_editor(), "2");
    editor.insert_nth_root();
    assert_eq!(editor.display(), "2\u{221a}");
    assert_eq!(editor.cursor(), 1);
    assert_eq!(editor.number_mode(), NumberMode::Subscript);
    let mut editor = typed_into(blank_editor(), "8");
    editor.select(0, 1);
    editor.insert_nth_root();
    assert_eq!(editor.display(), "\u{221a}(8)");
    assert_eq!(editor.cursor(), 0);
}

#[test]
fn a_logarithm_comes_before_its_argument() {
    // math-equation.vala:1154-1162.
    let mut editor = blank_editor();
    editor.insert_logarithm();
    assert_eq!(editor.display(), "log");
    assert_eq!(editor.number_mode(), NumberMode::Subscript);
    let mut editor = typed_into(blank_editor(), "x");
    editor.select(1, 0);
    editor.insert_logarithm();
    assert_eq!(editor.display(), "log(x)");
    editor.undo();
    assert_eq!(
        editor.display(),
        "x",
        "one command, one step of the history"
    );
}

#[test]
fn an_exponent_without_a_selection_begins_superscript() {
    // math-equation.vala:1190-1202.
    let mut editor = typed_into(blank_editor(), "2");
    editor.insert_exponent("\u{d7}10");
    assert_eq!(editor.display(), "2\u{d7}10");
    assert_eq!(editor.number_mode(), NumberMode::Superscript);
    editor.set_number_mode(NumberMode::Normal);
    editor.insert_exponent("");
    assert_eq!(editor.display(), "2\u{d7}10^");
}

#[test]
fn a_selected_integer_becomes_a_superscript_exponent() {
    // math-equation.vala:1204-1237.
    let mut editor = typed_into(blank_editor(), "12");
    editor.select(2, 0);
    editor.insert_exponent("");
    assert_eq!(editor.display(), "\u{b9}\u{b2}");
    assert_eq!(editor.cursor(), 0);
    let mut editor = blank_editor();
    editor.insert_subtract();
    let mut editor = typed_into(editor, "3");
    editor.select(0, 2);
    editor.insert_exponent("\u{d7}10");
    assert_eq!(editor.display(), "\u{d7}10\u{207b}\u{b3}");
    assert_eq!(editor.cursor(), 5);
}

#[test]
fn any_other_selection_becomes_a_bracketed_exponent() {
    let mut editor = typed_into(blank_editor(), "x");
    editor.select(0, 1);
    editor.insert_exponent("");
    assert_eq!(editor.display(), "^(x)");
    assert_eq!(editor.cursor(), 0);
    let mut editor = typed_into(blank_editor(), "-");
    editor.select(0, 1);
    editor.insert_exponent("e");
    assert_eq!(editor.display(), "e^(-)");
    assert_eq!(editor.cursor(), 4);
}

#[test]
fn backspace_deletes_before_the_cursor_or_the_selection() {
    // math-equation.vala:1592-1610.
    let mut editor = typed_into(blank_editor(), "123");
    editor.backspace();
    assert_eq!(editor.display(), "12");
    editor.place_cursor(0);
    editor.backspace();
    assert_eq!(editor.display(), "12");
    editor.select(0, 2);
    editor.backspace();
    assert_eq!(editor.display(), "");
    editor.backspace();
    assert!(editor.is_empty());
}

#[test]
fn delete_next_deletes_after_the_cursor() {
    // math-equation.vala:1579-1590.
    let mut editor = typed_into(blank_editor(), "12");
    editor.delete_next();
    assert_eq!(editor.display(), "12");
    editor.place_cursor(0);
    editor.delete_next();
    assert_eq!(editor.display(), "2");
}

#[test]
fn clear_empties_the_display_and_the_status() {
    // math-equation.vala:1612-1624.
    let mut editor = typed_into(blank_editor(), "12");
    editor.redo();
    assert_eq!(status_words(&editor), "No redo history");
    editor.set_number_mode(NumberMode::Superscript);
    editor.clear();
    assert!(editor.is_empty());
    assert_eq!(editor.status(), None);
    assert_eq!(editor.number_mode(), NumberMode::Normal);
}

#[test]
fn spaces_before_the_cursor_are_removed() {
    // math-equation.vala:287-302.
    let mut editor = typed_into(blank_editor(), "x  ");
    assert_eq!(editor.display(), "x  ");
    editor.remove_trailing_spaces();
    assert_eq!(editor.display(), "x");
    let mut editor = typed_into(blank_editor(), "  ");
    editor.remove_trailing_spaces();
    assert!(editor.is_empty());
}

#[test]
fn undo_restores_the_text_before_an_insert() {
    let mut editor = typed_into(blank_editor(), "12");
    assert!(editor.has_undo());
    editor.undo();
    assert_eq!(editor.display(), "1");
    assert!(editor.has_redo());
    editor.redo();
    assert_eq!(editor.display(), "12");
    editor.undo();
    editor.undo();
    assert_eq!(editor.display(), "");
    assert!(!editor.has_undo());
}

#[test]
fn undo_without_history_says_so() {
    // math-equation.vala:555-560 and :576-581.
    let mut editor = blank_editor();
    editor.undo();
    assert_eq!(status_words(&editor), "No undo history");
    editor.redo();
    assert_eq!(status_words(&editor), "No redo history");
    editor.insert("1");
    assert_eq!(
        editor.status(),
        None,
        "an edit empties the status line (:461-462)"
    );
}

#[test]
fn a_new_edit_forgets_what_redo_held() {
    let mut editor = typed_into(blank_editor(), "12");
    editor.undo();
    editor.insert("3");
    assert!(!editor.has_redo());
    assert_eq!(editor.display(), "13");
}

#[test]
fn a_replacement_by_the_view_is_one_step() {
    let mut editor = typed_into(blank_editor(), "12");
    editor.replace_text(0..2, "3");
    assert_eq!(editor.display(), "3");
    editor.undo();
    assert_eq!(editor.display(), "12");
}

#[test]
fn undo_gives_back_the_answer_as_it_stood() {
    // math-equation.vala:467 and :568-569: the snapshot the answer was set
    // after takes it, and undo reads the snapshot beneath.
    let mut editor = typed_into(blank_editor(), "1");
    editor.set_number(&whole_number(5));
    editor.insert("+");
    editor.undo();
    assert_eq!(editor.display(), "5");
    assert_eq!(editor.answer_span(), Some(0..1));
    assert_eq!(editor.answer().to_integer(), 5);
    editor.undo();
    assert_eq!(editor.display(), "1");
    assert_eq!(editor.answer_span(), None);
    assert_eq!(editor.answer().to_integer(), 0);
    editor.redo();
    assert_eq!(editor.display(), "5");
    assert_eq!(editor.answer().to_integer(), 5);
}

#[test]
fn a_shown_number_is_the_answer() {
    // math-equation.vala:837-869, :735-738 and :792-801.
    let mut editor = blank_editor();
    editor.set_number(&whole_number(42));
    assert_eq!(editor.display(), "42");
    assert_eq!(editor.answer_span(), Some(0..2));
    assert!(editor.is_result());
    assert_eq!(editor.equation(), "_ ");
    assert_eq!(editor.number().map(|number| number.to_integer()), Some(42));
}

#[test]
fn a_digit_typed_after_an_answer_begins_a_new_equation() {
    // math-equation.vala:1698-1707; one step, where upstream took two.
    let mut editor = blank_editor();
    editor.set_number(&whole_number(5));
    editor.insert("7");
    assert_eq!(editor.display(), "7");
    assert_eq!(editor.answer_span(), None);
    editor.undo();
    assert_eq!(editor.display(), "5");
    assert_eq!(editor.answer_span(), Some(0..1));
}

#[test]
fn an_operator_typed_after_an_answer_keeps_it() {
    let mut editor = blank_editor();
    editor.set_number(&whole_number(5));
    editor.insert("+");
    editor.insert("2");
    assert_eq!(editor.display(), "5+2");
    assert_eq!(editor.answer_span(), Some(0..1));
    assert_eq!(editor.equation(), "_ +2");
    assert!(!editor.is_result());
}

#[test]
fn an_edit_inside_the_answer_makes_it_plain_text() {
    // math-equation.vala:1709-1721 and :1744-1754.
    let mut editor = blank_editor();
    editor.set_number(&whole_number(123));
    editor.place_cursor(1);
    editor.insert("+");
    assert_eq!(editor.display(), "1+23");
    assert_eq!(editor.answer_span(), None);
    let mut editor = blank_editor();
    editor.set_number(&whole_number(123));
    editor.place_cursor(0);
    editor.insert("4");
    assert_eq!(editor.display(), "4123");
    assert_eq!(editor.answer_span(), None);
    let mut editor = blank_editor();
    editor.set_number(&whole_number(123));
    editor.backspace();
    assert_eq!(editor.display(), "12");
    assert_eq!(editor.answer_span(), None);
}

#[test]
fn typed_digits_are_grouped_where_separators_are_shown() {
    // math-equation.vala:304-383.
    let mut editor = typed_into(grouping_editor(), "1234567");
    assert_eq!(editor.display(), "1,234,567");
    assert_eq!(editor.equation(), "1234567");
    assert_eq!(editor.copy_text(), "1234567");
    editor.insert(".");
    let editor = typed_into(editor, "2345");
    assert_eq!(editor.display(), "1,234,567.2345");
}

#[test]
fn a_separator_outside_a_number_becomes_the_base_separator() {
    // math-equation.vala:358-373: a separator where no number holds it is
    // deleted and written as the representation base's separator --
    // upstream's behaviour, kept.
    let editor = typed_into(grouping_editor(), "a,b");
    assert_eq!(editor.display(), "a,b");
    let mut editor = grouping_editor();
    editor.set_base(16);
    let editor = typed_into(editor, "g,h");
    assert_eq!(editor.display(), "g\u{202f}h");
}

#[test]
fn a_space_after_a_digit_is_taken_for_a_misplaced_separator() {
    // math-equation.vala:358-366: within a number it is deleted.
    let editor = typed_into(blank_editor(), "1 x");
    assert_eq!(editor.display(), "1x");
    let mut editor = blank_editor();
    editor.replace_text(0..0, "1  2+3");
    assert_eq!(editor.display(), "12+3");
}

#[test]
fn showing_separators_regroups_the_display() {
    let mut editor = typed_into(blank_editor(), "1234567");
    editor.set_show_separators(true);
    assert_eq!(editor.display(), "1 234 567");
    editor.set_show_separators(false);
    assert_eq!(editor.display(), "1234567");
}

#[test]
fn a_change_of_format_writes_the_answer_anew() {
    // math-equation.vala:237-285 and :599-648.
    let mut editor = blank_editor();
    editor.set_number(&Number::fraction(Settings::default().precision, 1, 3));
    assert_eq!(editor.display(), "0.333333333");
    editor.set_accuracy(2);
    assert_eq!(editor.display(), "0.33");
    editor.set_show_zeroes(true);
    editor.set_number(&Number::fraction(Settings::default().precision, 1, 2));
    assert_eq!(editor.display(), "0.50");
    let mut editor = blank_editor();
    editor.set_number(&whole_number(1234));
    editor.set_format(Format::Scientific);
    assert_eq!(editor.display(), "1.234\u{d7}10\u{b3}");
    assert_eq!(
        editor.answer_span(),
        Some(0..editor.display().chars().count())
    );
    assert_eq!(editor.status(), None);
}

#[test]
fn settings_already_set_change_nothing() {
    let mut editor = blank_editor();
    editor.set_number(&whole_number(7));
    editor.set_accuracy(9);
    editor.set_show_separators(false);
    editor.set_show_zeroes(false);
    editor.set_format(Format::Automatic);
    editor.set_base(10);
    editor.set_word_size(64);
    assert_eq!(editor.display(), "7");
    assert!(editor.has_undo());
    editor.undo();
    assert!(
        editor.is_empty(),
        "the settings took no step of the history"
    );
}

#[test]
fn an_answer_too_long_for_the_fixed_format_says_so() {
    // serializer.vala:357-360 through math-equation.vala:278-282 and
    // :864-868: the display shows zero and the status line why.
    let mut budget = Budget::new(Limits::interactive());
    let huge = whole_number(10)
        .power_integer(700, &mut budget)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut editor = blank_editor();
    editor.set_number(&huge);
    assert_eq!(editor.status(), None);
    editor.set_format(Format::Fixed);
    assert_eq!(editor.display(), "0");
    let expected = "The result is too long to display in fixed format. Try other result formats";
    assert_eq!(status_words(&editor), expected);
    editor.set_number(&huge);
    assert_eq!(editor.display(), "0");
    assert_eq!(status_words(&editor), expected);
}

#[test]
fn a_new_base_writes_a_typed_number_in_it() {
    // math-equation.vala:650-666.
    let mut editor = typed_into(blank_editor(), "255");
    editor.set_base(16);
    assert_eq!(editor.display(), "FF");
    assert_eq!(editor.settings().base, 16);
    assert_eq!(editor.serialiser().base, 16);
    let mut editor = blank_editor();
    editor.set_number(&whole_number(255));
    editor.set_base(2);
    assert_eq!(editor.display(), "11111111");
    assert_eq!(editor.answer_span(), Some(0..8));
    let mut editor = typed_into(blank_editor(), "1+");
    editor.set_base(16);
    assert_eq!(editor.display(), "1+");
}

#[test]
fn hexadecimal_letters_are_digits_in_base_sixteen() {
    let mut editor = grouping_editor();
    editor.set_base(16);
    let editor = typed_into(editor, "ABCDE");
    assert_eq!(editor.display(), "A\u{202f}BCDE");
    assert_eq!(editor.equation(), "ABCDE");
}

#[test]
fn the_angle_unit_is_a_setting() {
    let mut editor = blank_editor();
    editor.set_angle(atomos_calculator_model::number::AngleUnit::Radians);
    assert_eq!(
        editor.settings().angle,
        atomos_calculator_model::number::AngleUnit::Radians
    );
}

#[test]
fn a_typed_number_is_rewritten_as_input() {
    // math-equation.vala:871-882: fixed, without trailing zeroes.
    let mut editor = blank_editor();
    editor.set_show_zeroes(true);
    editor.set_format(Format::Scientific);
    editor.set_number_as_input(&Number::fraction(Settings::default().precision, 1, 4));
    assert_eq!(editor.display(), "0.25");
    assert_eq!(editor.answer_span(), None);
    assert_eq!(editor.serialiser().format, Format::Scientific);
    assert!(editor.serialiser().show_zeroes);
}

#[test]
fn storing_assigns_the_shown_number() {
    // math-equation.vala:822-829.
    let mut editor = typed_into(blank_editor(), "42");
    match editor.store("x") {
        Some(Effect::Assignment { name, value }) => {
            assert_eq!(name, "x");
            assert_eq!(value.to_integer(), 42);
        }
        other => panic!("an assignment of x, not {other:?}"),
    }
    let mut editor = typed_into(blank_editor(), "4+");
    assert!(editor.store("x").is_none());
    assert_eq!(status_words(&editor), "No sane value to store");
}

#[test]
fn copying_takes_the_selection_without_separators() {
    // math-equation.vala:522-532.
    let mut editor = typed_into(grouping_editor(), "12345+6");
    assert_eq!(editor.display(), "12,345+6");
    editor.select(0, 6);
    assert_eq!(editor.copy_text(), "12345");
    editor.select(1, 3);
    assert_eq!(
        editor.copy_text(),
        "2",
        "a separator between two digits goes at the edge too"
    );
}

#[test]
fn pasted_line_breaks_become_spaces() {
    // math-equation.vala:546-551.
    let mut editor = blank_editor();
    editor.paste("x\ny");
    assert_eq!(editor.display(), "x y");
}

#[test]
fn a_set_text_holds_no_answer() {
    // math-equation.vala:831-835.
    let mut editor = blank_editor();
    editor.set_number(&whole_number(3));
    editor.set("4+5");
    assert_eq!(editor.display(), "4+5");
    assert_eq!(editor.answer_span(), None);
}

#[test]
fn signs_and_radixes_alone_are_no_number_yet() {
    // math-equation.vala:740-748.
    for text in ["+", "-", "\u{2212}", ".", "+.", "-.", "\u{2212}."] {
        let mut editor = blank_editor();
        editor.set(text);
        assert!(editor.is_sign_radix(), "{text}");
    }
    for text in ["", "5", "-5", "..", "a."] {
        let mut editor = blank_editor();
        editor.set(text);
        assert!(!editor.is_sign_radix(), "{text}");
    }
}

#[test]
fn a_bit_toggled_changes_the_integer() {
    // math-equation.vala:1626-1684: bits counted from the most significant.
    let mut editor = typed_into(blank_editor(), "5");
    editor.toggle_bit(63);
    assert_eq!(editor.display(), "4");
    assert!(editor.is_result());
    editor.toggle_bit(62);
    assert_eq!(editor.display(), "6");
    let mut editor = blank_editor();
    editor.insert_subtract();
    let mut editor = typed_into(editor, "1");
    editor.toggle_bit(63);
    assert_eq!(editor.display(), "\u{2212}2");
}

#[test]
fn the_sign_bit_of_a_word_makes_a_negative_integer_positive() {
    // math-equation.vala:1650-1655.
    let mut editor = blank_editor();
    editor.set_word_size(8);
    editor.insert_subtract();
    let mut editor = typed_into(editor, "1");
    editor.toggle_bit(56);
    assert_eq!(editor.display(), "127");
}

#[test]
fn a_bit_of_a_float_toggles_its_ieee_representation() {
    // math-equation.vala:1631-1649 and :1660-1676.
    let mut editor = typed_into(blank_editor(), "1.5");
    editor.toggle_bit(0);
    assert_eq!(editor.display(), "\u{2212}1.5");
    let mut editor = blank_editor();
    editor.set_word_size(32);
    let mut editor = typed_into(editor, "1.5");
    editor.toggle_bit(32);
    assert_eq!(editor.display(), "\u{2212}1.5");
}

#[test]
fn bits_the_panel_never_offers_change_nothing() {
    let mut editor = blank_editor();
    editor.set_word_size(16);
    let mut editor = typed_into(editor, "1.5");
    editor.toggle_bit(0);
    assert_eq!(editor.display(), "1.5", "a float at 16 bits");
    let mut editor = typed_into(blank_editor(), "5");
    editor.toggle_bit(64);
    assert_eq!(editor.display(), "5", "no 65th bit");
    let mut editor = typed_into(blank_editor(), "1+");
    editor.toggle_bit(63);
    assert_eq!(editor.display(), "1+", "no number");
    let mut editor = blank_editor();
    editor.set_number(&Number::gaussian(Settings::default().precision, 1, 2));
    editor.toggle_bit(63);
    assert_eq!(editor.display(), "1+2i", "a complex number");
}

#[test]
fn a_smaller_word_masks_the_integer() {
    // math-equation.vala:73-102.
    let mut editor = typed_into(blank_editor(), "300");
    editor.set_word_size(8);
    assert_eq!(editor.display(), "44");
    assert_eq!(editor.answer_span(), None);
    let mut editor = blank_editor();
    editor.set_number(&whole_number(300));
    editor.set_word_size(8);
    assert_eq!(editor.display(), "44");
    assert!(editor.is_result());
}

#[test]
fn a_negative_integer_keeps_its_sign_within_the_word() {
    let mut editor = blank_editor();
    editor.insert_subtract();
    let mut editor = typed_into(editor, "1");
    editor.set_word_size(8);
    assert_eq!(editor.display(), "\u{2212}1");
    let mut editor = blank_editor();
    editor.insert_subtract();
    let mut editor = typed_into(editor, "200");
    editor.set_word_size(8);
    assert_eq!(editor.display(), "56");
}

#[test]
fn word_sizes_leave_what_they_cannot_mask() {
    for text in ["1.5", "+", "1+"] {
        let mut editor = blank_editor();
        editor.set(text);
        editor.set_word_size(8);
        assert_eq!(editor.display(), text);
    }
    let mut editor = blank_editor();
    editor.set_word_size(0);
    editor.set_word_size(64);
    let mut editor = typed_into(editor, "300");
    editor.set_word_size(0);
    assert_eq!(editor.display(), "300");
    assert_eq!(editor.settings().word_size, 0);
}

/// The digits of `number` grouped by the separators' specification: the
/// locale's rule (a group of `size` digits counted from the radix leftwards,
/// the fraction ungrouped), applied to a digit string with an optional
/// fraction.
fn grouped_by_specification(number: &str, size: usize, separator: char) -> String {
    let (whole, fraction) = number
        .split_once('.')
        .map_or((number, None), |(whole, fraction)| (whole, Some(fraction)));
    let digits: Vec<char> = whole.chars().collect();
    let mut written = String::new();
    for (index, digit) in digits.iter().enumerate() {
        let remaining = digits.len() - index;
        if index > 0 && remaining.is_multiple_of(size) {
            written.push(separator);
        }
        written.push(*digit);
    }
    if let Some(fraction) = fraction {
        written.push('.');
        written.push_str(fraction);
    }
    written
}

/// The bound on an expression's characters, the evaluation's.
const BOUND: usize = Limits::interactive().input_characters;

#[test]
fn typing_is_bounded_at_what_an_evaluation_reads() {
    // Requirement: every way in is bounded by the evaluation's
    // input_characters, with its message (archreview-r31 R31-10). Technique:
    // boundary values -- the bound, one past it -- on typing, which comes as
    // a replacement of no characters. Oracle: Limits::interactive() and the
    // evaluation, which reads the display at the bound and refuses one more.
    let mut editor = blank_editor();
    editor.replace_text(0..0, &"1".repeat(BOUND - 1));
    editor.replace_text(BOUND - 1..BOUND - 1, "+");
    assert_eq!(editor.equation().chars().count(), BOUND);
    assert_eq!(editor.status(), None);
    let budget = Budget::new(Limits::interactive());
    assert!(budget.check_input(&editor.equation()).is_ok());
    editor.replace_text(BOUND..BOUND, "2");
    assert_eq!(editor.equation().chars().count(), BOUND);
    assert_eq!(status_words(&editor), "Expression is too long");
    assert!(
        budget
            .check_input(&format!("{}2", editor.equation()))
            .is_err()
    );
    // Deleting is never refused, and makes room again.
    editor.replace_text(BOUND - 1..BOUND, "");
    assert_eq!(editor.status(), None);
    editor.replace_text(BOUND - 1..BOUND - 1, "2");
    assert_eq!(editor.equation().chars().count(), BOUND);
    assert!(editor.equation().ends_with('2'));
}

#[test]
fn a_drop_over_a_selection_is_bounded_without_what_it_replaces() {
    // Requirement: every way in is bounded by the evaluation's
    // input_characters (archreview-r31 R31-10).
    // Technique: boundary values of a drop, which replaces the selection.
    // Oracle: the expression after the drop is the text kept and the text
    // dropped, at most the bound.
    let mut editor = blank_editor();
    editor.replace_text(0..0, &"1".repeat(BOUND));
    editor.replace_text(10..20, &"2".repeat(10));
    assert_eq!(editor.equation().chars().count(), BOUND);
    assert_eq!(editor.status(), None);
    assert_eq!(editor.equation()[10..20], "2".repeat(10));
    editor.replace_text(10..20, &"3".repeat(11));
    assert_eq!(status_words(&editor), "Expression is too long");
    assert_eq!(editor.equation()[10..20], "2".repeat(10));
    // A refused edit is no step of the history.
    editor.undo();
    assert_eq!(editor.equation(), "1".repeat(BOUND));
}

#[test]
fn a_paste_is_bounded_with_what_the_display_holds() {
    // Requirement: every way in is bounded by the evaluation's
    // input_characters (archreview-r31 R31-10).
    // Technique: boundary values of a paste into a display that holds text
    // already. Oracle: the bound is the expression's, not the paste's.
    let mut editor = blank_editor();
    editor.paste(&"1".repeat(BOUND));
    assert_eq!(editor.equation().chars().count(), BOUND);
    let mut editor = typed_into(blank_editor(), "12");
    editor.paste(&"3".repeat(BOUND - 1));
    assert_eq!(editor.display(), "12");
    assert_eq!(status_words(&editor), "Expression is too long");
    editor.paste(&"3".repeat(BOUND - 2));
    assert_eq!(editor.equation().chars().count(), BOUND);
}

#[test]
fn digit_group_separators_are_no_characters_of_the_bound() {
    // Requirement: the bound counts as the evaluation counts, in the
    // equation, where a separator between digits is read past. Technique:
    // boundary value with grouping shown. Oracle: the equation's length.
    let mut editor = grouping_editor();
    editor.replace_text(0..0, &"1".repeat(BOUND));
    assert_eq!(editor.equation().chars().count(), BOUND);
    assert!(editor.display().chars().count() > BOUND);
    assert_eq!(editor.status(), None);
    let end = editor.display().chars().count();
    editor.replace_text(end..end, "1");
    assert_eq!(status_words(&editor), "Expression is too long");
    assert_eq!(editor.equation().chars().count(), BOUND);
}

#[test]
fn the_buttons_the_command_line_and_an_answer_are_bounded_alike() {
    // Requirement: every way in is bounded by the evaluation's
    // input_characters (archreview-r31 R31-10).
    // Technique: boundary values on every other way in: a button's
    // insertion, an insertion around the selection, a selected integer made
    // an exponent, a logarithm around the selection, and a text set whole.
    // Oracle: the bound, and a shown answer read as its name `_ `.
    let mut editor = blank_editor();
    editor.set(&"1".repeat(BOUND));
    assert_eq!(editor.equation().chars().count(), BOUND);
    editor.set(&"1".repeat(BOUND + 1));
    assert_eq!(status_words(&editor), "Expression is too long");
    assert_eq!(editor.equation().chars().count(), BOUND);
    editor.insert_digit(2);
    assert_eq!(status_words(&editor), "Expression is too long");
    editor.select(0, 2);
    editor.insert_between("(", ")", CursorGravity::End);
    assert_eq!(editor.equation().chars().count(), BOUND);
    editor.insert_logarithm();
    assert_eq!(editor.equation().chars().count(), BOUND);
    editor.select(0, 2);
    editor.insert_exponent("10");
    assert_eq!(editor.equation().chars().count(), BOUND);
    assert_eq!(status_words(&editor), "Expression is too long");
    // A selected integer made an exponent is judged as what replaces it.
    editor.set(&"1".repeat(BOUND - 1));
    editor.select(0, 2);
    editor.insert_exponent("");
    assert_eq!(editor.equation().chars().count(), BOUND - 1);
    assert!(editor.display().starts_with("\u{b9}\u{b9}"));
    // A shown answer is two characters of the expression, `_ `.
    let mut editor = blank_editor();
    editor.set_number(&whole_number(1_234_567));
    let end = editor.display().chars().count();
    editor.replace_text(end..end, &"+".repeat(BOUND - 2));
    assert_eq!(editor.equation().chars().count(), BOUND);
    assert_eq!(editor.status(), None);
    let end = editor.display().chars().count();
    editor.replace_text(end..end, "1");
    assert_eq!(status_words(&editor), "Expression is too long");
}

#[test]
fn a_refused_button_leaves_the_number_mode_as_it_was() {
    // Requirement: a refused edit changes nothing (archreview-r31 R31-10;
    // the quietfailures review's finding 2).
    // Technique: boundary value, the display at the bound, for each button
    // that sets a number mode after its insertion: a root with and without
    // a selection, a logarithm, an exponent after a base and a minus in both
    // its forms. Oracle: the mode and the superscript minus's choice before
    // the press, and a digit typed after it, written as it was before.
    let mut editor = blank_editor();
    editor.set(&"1".repeat(BOUND));
    editor.insert_logarithm();
    assert_eq!(status_words(&editor), "Expression is too long");
    assert_eq!(editor.number_mode(), NumberMode::Normal);
    editor.insert_nth_root();
    assert_eq!(editor.number_mode(), NumberMode::Normal);
    editor.select(0, 2);
    editor.insert_nth_root();
    assert_eq!(editor.number_mode(), NumberMode::Normal);
    editor.place_cursor(BOUND);
    editor.insert_exponent("10");
    assert_eq!(editor.number_mode(), NumberMode::Normal);
    editor.set_number_mode(NumberMode::Subscript);
    editor.insert_subtract();
    assert_eq!(editor.number_mode(), NumberMode::Subscript);
    editor.set_number_mode(NumberMode::Normal);
    editor.backspace();
    editor.backspace();
    editor.insert_digit(5);
    assert!(editor.equation().ends_with("15"));
    // A refused superscript minus leaves the minus's choice open.
    editor.insert_digit(2);
    editor.set_number_mode(NumberMode::Superscript);
    editor.insert_subtract();
    assert_eq!(editor.equation().chars().count(), BOUND);
    editor.backspace();
    editor.insert_subtract();
    assert!(editor.equation().ends_with("5\u{207b}"));
}

#[test]
fn an_edit_that_makes_the_answer_plain_counts_its_digits() {
    // Requirement: every way in is bounded by the evaluation's
    // input_characters (archreview-r31 R31-10).
    // Technique: partition of the edits by whether they make the answer
    // plain text. Oracle: an edit inside the answer reads it as its digits
    // (math-equation.vala:1686-1763), so they count to the bound.
    let mut editor = blank_editor();
    editor.set_number(&whole_number(1_234_567));
    let end = editor.display().chars().count();
    editor.replace_text(end..end, &"+".repeat(BOUND - 7));
    assert_eq!(editor.status(), None);
    editor.replace_text(3..3, "8");
    assert_eq!(status_words(&editor), "Expression is too long");
    assert_eq!(editor.answer_span(), Some(0..7));
    editor.replace_text(3..4, "8");
    assert_eq!(editor.answer_span(), None);
    assert_eq!(editor.equation().chars().count(), BOUND);
}

#[test]
fn a_replacement_that_ends_at_the_answer_s_start_counts_its_digits() {
    // Requirement: no edit passes the bound (archreview-r31 R31-10).
    // Technique: boundary values of a replacement whose removed characters
    // end where the answer starts: the deletion moves the answer to the
    // insertion's place, which makes it plain text
    // (math-equation.vala:1686-1763). Oracle: the equation's length after
    // the edit, read by the evaluation's measure.
    let shown = |pluses: usize| {
        let mut editor = blank_editor();
        editor.set_number(&whole_number(1_234_567));
        editor.select(0, 7);
        editor.insert_function("sqrt", true);
        assert_eq!(editor.equation(), "sqrt(_ )");
        let end = editor.display().chars().count();
        editor.replace_text(end..end, &"+".repeat(pluses));
        editor.select(0, 5);
        editor
    };
    let mut editor = shown(BOUND - 8);
    let before = editor.display();
    editor.insert_digit(9);
    assert_eq!(status_words(&editor), "Expression is too long");
    assert_eq!(editor.display(), before);
    let mut editor = shown(BOUND - 9);
    editor.insert_digit(9);
    assert_eq!(editor.status(), None);
    assert_eq!(editor.answer_span(), None);
    assert_eq!(editor.equation().chars().count(), BOUND);
    assert!(editor.equation().starts_with("91234567)"));
}

#[test]
fn a_logarithm_around_a_selection_inside_the_answer_is_refused_whole() {
    // Requirement: a refused edit changes nothing (archreview-r31 R31-10).
    // Technique: boundary values of a logarithm around a selection inside
    // the answer, whose `log` makes the answer plain text. Oracle: the
    // display before the edit, and the expression's length when it fits.
    let shown = |pluses: usize| {
        let mut editor = blank_editor();
        editor.set_number(&whole_number(1_234_567));
        editor.replace_text(7..7, &"+".repeat(pluses));
        editor.select(3, 5);
        editor
    };
    let mut editor = shown(BOUND - 11);
    let before = editor.display();
    editor.insert_logarithm();
    assert_eq!(status_words(&editor), "Expression is too long");
    assert_eq!(editor.display(), before);
    let mut editor = shown(BOUND - 12);
    editor.insert_logarithm();
    assert_eq!(editor.status(), None);
    assert!(editor.display().starts_with("123log(45)67"));
    assert_eq!(editor.equation().chars().count(), BOUND);
}

#[test]
fn a_replacement_of_a_digit_group_s_separator_stays_within_the_bound() {
    // Requirement: no edit passes the bound, and a refused one changes
    // nothing (calculatorbound; QA, 2026-12-24: the property's minimal case,
    // seed cc c8fd4d60f573...). Technique: the minimal case, a digit group's
    // separator replaced by text that ends in an operator, the text and the
    // text one character shorter. A replacement is a deletion and an
    // insertion, each regrouped, so that what it leaves is known only once
    // both are made: the test asks the bound of the outcome, not which
    // outcome it is, since the separator the regrouping leaves outside a
    // number is an open defect (calculator.md §13.1 item 21) whose mend
    // changes the count. Oracle: the evaluation's measure of the equation,
    // and the display before for an edit the bound refused.
    let text = "+ 0  + +.0 ..00.  ++";
    let shown = || {
        let mut editor = grouping_editor();
        editor.replace_text(0..0, &"1".repeat(BOUND - 20));
        assert_eq!(editor.display().chars().nth(14), Some(','));
        editor
    };
    let mut editor = shown();
    let before = editor.display();
    editor.replace_text(14..15, text);
    assert!(editor.equation().chars().count() <= BOUND);
    if status_words(&editor) == "Expression is too long" {
        assert_eq!(editor.display(), before);
    } else {
        assert_eq!(editor.status(), None);
        assert!(editor.display().contains(text));
    }
    let mut editor = shown();
    editor.replace_text(14..15, &text[1..]);
    assert_eq!(editor.status(), None);
    assert!(editor.display().contains(&text[1..]));
    assert!(editor.equation().chars().count() <= BOUND);
}

#[test]
fn a_refused_edit_leaves_undo_and_redo_as_they_were() {
    // Requirement: a refused edit changes nothing, its history included
    // (archreview-r31 R31-10; the editor's bound). Technique: a refusal
    // between an undo and its redo, which an admitted edit would forget.
    // Oracle: redo and undo answer as they would without the refused edit.
    let mut editor = blank_editor();
    editor.set(&"1".repeat(BOUND - 1));
    editor.insert("2");
    editor.undo();
    assert!(editor.has_redo());
    editor.paste("34");
    assert_eq!(status_words(&editor), "Expression is too long");
    assert_eq!(editor.display(), "1".repeat(BOUND - 1));
    assert!(editor.has_redo());
    editor.redo();
    assert_eq!(editor.display(), format!("{}2", "1".repeat(BOUND - 1)));
    editor.undo();
    editor.undo();
    assert!(editor.is_empty());
    assert!(!editor.has_undo());
}

#[test]
fn a_deletion_that_makes_the_answer_plain_is_bounded_too() {
    // Requirement: no edit passes the bound, a deletion included: one
    // inside the answer makes it plain text, its digits characters of the
    // expression (math-equation.vala:1686-1763). Technique: boundary values
    // of a backspace inside an answer of seven digits. Oracle: the
    // equation's length, and the display before a refused edit.
    let shown = |pluses: usize| {
        let mut editor = blank_editor();
        editor.set_number(&whole_number(1_234_567));
        editor.replace_text(7..7, &"+".repeat(pluses));
        editor.place_cursor(4);
        editor
    };
    let mut editor = shown(BOUND - 6 + 1);
    let before = editor.display();
    editor.backspace();
    assert_eq!(status_words(&editor), "Expression is too long");
    assert_eq!(editor.display(), before);
    assert_eq!(editor.answer_span(), Some(0..7));
    let mut editor = shown(BOUND - 6);
    editor.backspace();
    assert_eq!(editor.status(), None);
    assert_eq!(editor.answer_span(), None);
    assert!(editor.display().starts_with("123567+"));
    assert_eq!(editor.equation().chars().count(), BOUND);
}

#[test]
fn past_the_bound_after_a_new_base_an_edit_may_shorten_but_not_lengthen() {
    // Requirement: a new base, a setting, is not judged, and may leave an
    // expression past the bound; every edit then may shorten it, and none
    // lengthen it, undo included (the editor's bound). Technique: the longest number a
    // new base writes, a hexadecimal one of 65,535 bits and a half, negative,
    // at the highest precision, made binary: two characters past the bound.
    // Oracle: the fixed format's digits of that value, and the equation's
    // length.
    let settings = Settings {
        base: 16,
        precision: MAXIMUM_PRECISION,
        ..Settings::default()
    };
    let mut editor = Editor::new(settings, Serialiser::new(Format::Automatic, 16, 9));
    editor.set(&format!("\u{2212}7{}.8", "F".repeat(16_383)));
    editor.set_base(2);
    let binary = format!("\u{2212}{}.1", "1".repeat(65_535));
    assert_eq!(editor.display(), binary);
    assert_eq!(editor.equation().chars().count(), BOUND + 2);
    editor.insert_digit(1);
    assert_eq!(status_words(&editor), "Expression is too long");
    assert_eq!(editor.display(), binary);
    editor.backspace();
    assert_eq!(editor.status(), None);
    assert_eq!(editor.equation().chars().count(), BOUND + 1);
    editor.insert_digit(1);
    assert_eq!(status_words(&editor), "Expression is too long");
    assert_eq!(editor.equation().chars().count(), BOUND + 1);
    // Undo too is an edit the bound judges: it would lengthen the
    // expression past the bound again, and redo stays as it was.
    editor.undo();
    assert_eq!(status_words(&editor), "Expression is too long");
    assert_eq!(editor.equation().chars().count(), BOUND + 1);
    assert!(!editor.has_redo());
}

#[test]
fn a_text_longer_than_the_bound_is_refused_whole_and_its_separators_are_no_characters() {
    // Requirement: a text longer than the bound is refused whole, however
    // it comes -- a paste, typing, a text set whole -- and a text whose
    // separators are what makes it longer is admitted (the editor's bound;
    // that the refusal comes before the text is taken in is the unit test's
    // in `editor::bound`). Technique: boundary values of each way in, and a
    // grouped text of the bound's digits. Oracle: the display and the
    // history before, and the equation's length of what is admitted.
    let mut editor = typed_into(grouping_editor(), "12");
    editor.paste(&"3".repeat(BOUND + 1));
    assert_eq!(status_words(&editor), "Expression is too long");
    assert_eq!(editor.display(), "12");
    editor.replace_text(2..2, &"3".repeat(BOUND + 1));
    editor.set(&"3".repeat(BOUND + 1));
    assert_eq!(editor.display(), "12");
    assert!(!editor.has_redo());
    editor.undo();
    editor.undo();
    assert!(editor.is_empty());
    let mut grouped = grouping_editor();
    grouped.replace_text(0..0, &"1".repeat(BOUND));
    let mut editor = grouping_editor();
    editor.paste(&grouped.display());
    assert_eq!(editor.status(), None);
    assert_eq!(editor.display(), grouped.display());
    assert_eq!(editor.equation().chars().count(), BOUND);
}

/// The lengths measurement 0244 measures: from a long paste to the bound
/// of 64 Ki characters and past it.
const LENGTHS: [usize; 5] = [1_000, 10_000, 30_000, 65_535, 100_000];

/// Runs of each, the fastest and the median said.
const RUNS: usize = 5;

/// The fastest and the median of runs, in milliseconds.
fn summary(runs: &[Duration]) -> (f64, f64) {
    let milliseconds: Vec<f64> = runs.iter().map(|run| run.as_secs_f64() * 1e3).collect();
    let sample = Sample::new(&milliseconds).expect("runs");
    (sample.least(), sample.median())
}

/// What a paste of a long number, and a digit typed after it, cost on
/// the thread that edits, where GTK's loop waits for them (measurement
/// 0244).
#[test]
#[ignore = "a measurement: run it with --ignored when measurement 0244 is taken again, alone, in a release build"]
fn a_long_paste_and_a_digit_typed_after_it() {
    println!(
        "length\tpaste fastest ms\tpaste median ms\tdigit fastest ms\tdigit median ms\tdisplay"
    );
    for length in LENGTHS {
        let digits = "1".repeat(length);
        let mut pastes = Vec::new();
        let mut typings = Vec::new();
        let mut shown = 0;
        for _ in 0..RUNS {
            let mut editor = grouping_editor();
            let started = Instant::now();
            editor.replace_text(0..0, &digits);
            pastes.push(started.elapsed());
            let end = editor.display().chars().count();
            let started = Instant::now();
            editor.replace_text(end..end, "1");
            typings.push(started.elapsed());
            shown = editor.display().chars().count();
        }
        let (paste_fastest, paste_median) = summary(&pastes);
        let (digit_fastest, digit_median) = summary(&typings);
        println!(
            "{length}\t{paste_fastest:.3}\t{paste_median:.3}\t{digit_fastest:.3}\t{digit_median:.3}\t{shown}"
        );
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::with_cases(
        64,
        "Each case edits a display of tens of thousands of characters."
    ))]

    /// Requirement: the display groups the digits of every number as the
    /// locale's rule writes them, typed or pasted. Technique: property over
    /// every digit string with an optional fraction and the group sizes a
    /// locale has. Oracle: [`grouped_by_specification`], the rule written
    /// out.
    #[test]
    fn grouping_in_one_pass_is_the_locale_s_grouping(
        number in "[1-9][0-9]{0,40}(\\.[0-9]{1,8})?",
        size in 2usize..=4,
    ) {
        let mut serialiser = grouping_editor().serialiser().clone();
        serialiser.separator_count = size;
        let mut editor = Editor::new(Settings::default(), serialiser);
        editor.replace_text(0..0, &number);
        let expected = grouped_by_specification(&number, size, ',');
        prop_assert_eq!(editor.display(), expected.clone());
        let typed = typed_into(Editor::new(Settings::default(), editor.serialiser().clone()), &number);
        prop_assert_eq!(typed.display(), expected);
        prop_assert_eq!(editor.equation(), number);
    }

    /// Requirement: regrouping leaves the cursor after the same digits.
    /// Technique: property over a number and a paste of digits anywhere in
    /// it. Oracle: the digits before the cursor are those before the place
    /// of the paste and the pasted ones, and the display is the
    /// specification's grouping of the digits.
    #[test]
    fn regrouping_keeps_the_cursor_after_the_same_digits(
        number in "[1-9][0-9]{0,30}",
        pasted in "[0-9]{1,12}",
        place in 0usize..32,
    ) {
        let mut editor = typed_into(grouping_editor(), &number);
        let place = place.min(number.len());
        let offset = editor
            .display()
            .char_indices()
            .filter(|(_, character)| character.is_ascii_digit())
            .nth(place)
            .map_or(editor.display().chars().count(), |(index, _)| index);
        editor.place_cursor(offset);
        editor.paste(&pasted);
        let digits = format!("{}{pasted}{}", &number[..place], &number[place..]);
        prop_assert_eq!(editor.display(), grouped_by_specification(&digits, 3, ','));
        let before: usize = editor
            .display()
            .chars()
            .take(editor.cursor())
            .filter(char::is_ascii_digit)
            .count();
        prop_assert_eq!(before, place + pasted.len());
    }

}

/// The cases the first and last properties below draw since their classes
/// reach beyond ASCII, pinned: a Greek alpha, an Arabic three, a no-break
/// and a thin space, a vertical tab and a next line, typed, undo to the
/// empty display with the cursor in the text throughout, and put into the
/// view leave every position in it. Technique: equivalence partition (one
/// case of each class). Oracle: the properties' own.
#[test]
fn letters_and_spaces_beyond_ascii_undo_to_nothing_and_stay_in_the_text() {
    for text in ["\u{3b1}\u{663}", "1\u{a0}2\u{2009}3", "4\u{b}5\u{85}6"] {
        let mut editor = grouping_editor();
        for character in text.chars() {
            editor.insert(&character.to_string());
            assert!(
                editor.cursor() <= editor.display().chars().count(),
                "{text:?}"
            );
        }
        let mut steps = 0;
        while editor.has_undo() && steps <= text.chars().count() * 2 + 2 {
            editor.undo();
            steps += 1;
        }
        assert_eq!(editor.display(), "", "{text:?}");
    }
    let mut editor = blank_editor();
    editor.set_number(&whole_number(1_234_567));
    editor.replace_text(2..4, "\u{3b1}\u{a0}\u{85}\u{663}");
    let count = editor.display().chars().count();
    assert!(editor.cursor() <= count);
    if let Some(span) = editor.answer_span() {
        assert!(span.start < span.end && span.end <= count);
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Whatever is typed, undoing every step returns to the empty display,
    /// and the cursor never leaves the text.
    // Letters and spaces beyond ASCII's too -- a Greek alpha, an Arabic
    // three, a no-break and a thin space, and the two the editor's spaces
    // leave out, the vertical tab and the next line.
    #[test]
    fn every_typed_text_undoes_to_nothing(
        text in "[0-9+.,\u{d7}><() a-c\u{b2}\u{2212}\u{3b1}\u{663}\u{a0}\u{2009}\u{b}\u{85}]{0,24}",
    ) {
        let mut editor = grouping_editor();
        for character in text.chars() {
            editor.insert(&character.to_string());
            prop_assert!(editor.cursor() <= editor.display().chars().count());
        }
        let mut steps = 0;
        while editor.has_undo() {
            editor.undo();
            steps += 1;
            prop_assert!(steps <= text.chars().count() * 2 + 2);
        }
        prop_assert_eq!(editor.display(), "");
    }

    /// Grouping never changes the equation an evaluation reads.
    #[test]
    fn grouping_keeps_the_equation(digits in "[1-9][0-9]{0,20}") {
        let grouped = typed_into(grouping_editor(), &digits);
        let plain = typed_into(blank_editor(), &digits);
        prop_assert_eq!(grouped.equation(), plain.equation());
        prop_assert_eq!(grouped.equation(), digits);
    }

    /// Any edit of the view leaves a cursor and an answer within the text.
    #[test]
    fn view_edits_keep_every_position_in_the_text(
        start in 0usize..8,
        length in 0usize..8,
        // As above, beyond ASCII too.
        text in "[0-9a-z+ \u{3b1}\u{663}\u{a0}\u{85}]{0,6}",
    ) {
        let mut editor = blank_editor();
        editor.set_number(&whole_number(1_234_567));
        editor.replace_text(start..start + length, &text);
        let count = editor.display().chars().count();
        prop_assert!(editor.cursor() <= count);
        if let Some(span) = editor.answer_span() {
            prop_assert!(span.start < span.end && span.end <= count);
        }
    }
}

/// An operation the display can be given: every one that changes its text,
/// its cursor or its history, and the digits' grouping, a setting.
#[derive(Debug, Clone)]
enum Edit {
    /// The view's replacement of characters from an offset, counted from
    /// the start or from the end: typing, a drop, a deletion, a cut.
    Replace(usize, bool, usize, String),
    /// A paste.
    Paste(String),
    /// A button's text.
    Insert(String),
    /// A digit, in the number mode's script.
    Digit(u32),
    /// The radix.
    Point,
    /// Text around the selection.
    Between(String, String),
    /// A bracket.
    Brackets,
    /// A function, with brackets forced or not.
    Function(bool),
    /// A symbol, after the selection or before it.
    Symbol(bool),
    /// A name.
    Alpha,
    /// A square.
    Square,
    /// A root.
    Root,
    /// A logarithm.
    Logarithm,
    /// An exponent after a base, or none.
    Exponent(String),
    /// A minus.
    Subtract,
    /// A number put in, as from the history or a conversion.
    Number(i64),
    /// A text set whole, as from the command line or the history: ones to
    /// within a few characters of the bound, and a text after them.
    Set(usize, String),
    /// An answer of seven to the power of this, shown.
    Answer(u32),
    /// A number shown as typed input.
    AsInput(i64),
    /// The character before the cursor or the selection deleted.
    Backspace,
    /// The character after the cursor deleted.
    DeleteNext,
    /// The display emptied.
    Clear,
    /// The spaces before the cursor deleted.
    TrailingSpaces,
    /// Undo.
    Undo,
    /// Redo.
    Redo,
    /// A selection, its ends counted from the start or from the end.
    Select(usize, usize, bool),
    /// A bit of the number shown flipped.
    ToggleBit(u32),
    /// The number mode.
    Mode(u8),
    /// Digits grouped or not.
    Grouping(bool),
}

/// A text an edit puts in: digits, operators, separators, radixes, names
/// and the characters upstream rewrites.
fn edit_text() -> impl Strategy<Value = String> {
    "[0-9a-f+,. _()\u{d7}<>\u{2212}\u{b2}]{0,24}"
}

/// Every edit, each about as often.
fn edits() -> impl Strategy<Value = Edit> {
    prop_oneof![
        (0usize..48, any::<bool>(), 0usize..8, edit_text()).prop_map(
            |(place, from_end, length, text)| Edit::Replace(place, from_end, length, text)
        ),
        edit_text().prop_map(Edit::Paste),
        edit_text().prop_map(Edit::Insert),
        (0u32..17).prop_map(Edit::Digit),
        Just(Edit::Point),
        (edit_text(), edit_text()).prop_map(|(start, end)| Edit::Between(start, end)),
        Just(Edit::Brackets),
        any::<bool>().prop_map(Edit::Function),
        any::<bool>().prop_map(Edit::Symbol),
        Just(Edit::Alpha),
        Just(Edit::Square),
        Just(Edit::Root),
        Just(Edit::Logarithm),
        "(10)?".prop_map(Edit::Exponent),
        Just(Edit::Subtract),
        any::<i64>().prop_map(Edit::Number),
        (0usize..48, edit_text()).prop_map(|(short, text)| Edit::Set(short, text)),
        (1u32..400).prop_map(Edit::Answer),
        any::<i64>().prop_map(Edit::AsInput),
        Just(Edit::Backspace),
        Just(Edit::DeleteNext),
        Just(Edit::Clear),
        Just(Edit::TrailingSpaces),
        Just(Edit::Undo),
        Just(Edit::Redo),
        (0usize..48, 0usize..48, any::<bool>())
            .prop_map(|(cursor, bound, from_end)| Edit::Select(cursor, bound, from_end)),
        (0u32..64).prop_map(Edit::ToggleBit),
        (0u8..3).prop_map(Edit::Mode),
        any::<bool>().prop_map(Edit::Grouping),
    ]
}

/// An offset `place` characters from the display's start or its end.
fn offset(editor: &Editor, place: usize, from_end: bool) -> usize {
    let length = editor.display().chars().count();
    if from_end {
        length.saturating_sub(place)
    } else {
        place.min(length)
    }
}

/// Makes an edit.
fn make(editor: &mut Editor, edit: &Edit) {
    match edit {
        Edit::Replace(place, from_end, length, text) => {
            let start = offset(editor, *place, *from_end);
            editor.replace_text(start..start + length, text);
        }
        Edit::Paste(text) => editor.paste(text),
        Edit::Insert(text) => editor.insert(text),
        Edit::Digit(digit) => editor.insert_digit(*digit),
        Edit::Point => editor.insert_numeric_point(),
        Edit::Between(start, end) => editor.insert_between(start, end, CursorGravity::End),
        Edit::Brackets => editor.insert_brackets('(', ')'),
        Edit::Function(forced) => editor.insert_function("sin", *forced),
        Edit::Symbol(after) => editor.insert_symbol("!", *after),
        Edit::Alpha => editor.insert_alpha("x"),
        Edit::Square => editor.insert_square(),
        Edit::Root => editor.insert_nth_root(),
        Edit::Logarithm => editor.insert_logarithm(),
        Edit::Exponent(base) => editor.insert_exponent(base),
        Edit::Subtract => editor.insert_subtract(),
        Edit::Number(value) => editor.insert_number(&whole_number(*value)),
        Edit::Set(short, text) => editor.set(&format!("{}{text}", "1".repeat(BOUND - short))),
        Edit::Answer(power) => {
            let mut budget = Budget::new(Limits::interactive());
            let answer = whole_number(7)
                .power_integer(i64::from(*power), &mut budget)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            editor.set_number(&answer);
        }
        Edit::AsInput(value) => editor.set_number_as_input(&whole_number(*value)),
        Edit::Backspace => editor.backspace(),
        Edit::DeleteNext => editor.delete_next(),
        Edit::Clear => editor.clear(),
        Edit::TrailingSpaces => editor.remove_trailing_spaces(),
        Edit::Undo => editor.undo(),
        Edit::Redo => editor.redo(),
        Edit::Select(cursor, bound, from_end) => {
            let cursor = offset(editor, *cursor, *from_end);
            let bound = offset(editor, *bound, *from_end);
            editor.select(cursor, bound);
        }
        Edit::ToggleBit(bit) => editor.toggle_bit(*bit),
        Edit::Mode(mode) => editor.set_number_mode(match mode {
            0 => NumberMode::Normal,
            1 => NumberMode::Superscript,
            _ => NumberMode::Subscript,
        }),
        Edit::Grouping(grouping) => editor.set_show_separators(*grouping),
    }
}

/// What a refused edit must leave as it was: the text, the cursor, the
/// selection, the answer's span, the number mode and the history's ends.
#[derive(Debug, PartialEq)]
struct Visible {
    /// The text.
    display: String,
    /// The cursor.
    cursor: usize,
    /// The selection.
    selection: Option<std::ops::Range<usize>>,
    /// The answer's span.
    answer: Option<std::ops::Range<usize>>,
    /// What the digit buttons write.
    number_mode: NumberMode,
    /// Whether undo has a step.
    has_undo: bool,
    /// Whether redo has a step.
    has_redo: bool,
}

impl Visible {
    /// What `editor` shows.
    fn of(editor: &Editor) -> Self {
        Self {
            display: editor.display(),
            cursor: editor.cursor(),
            selection: editor.selection(),
            answer: editor.answer_span(),
            number_mode: editor.number_mode(),
            has_undo: editor.has_undo(),
            has_redo: editor.has_redo(),
        }
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::with_cases(
        64,
        "Each case edits a display of 65,536 characters up to eight times: 256 cases took \
        158 s in a debug build on atomos-build12."
    ))]

    /// Requirement: no edit from a display within the bound leaves one
    /// beyond it, and a refused edit changes nothing, its history included
    /// (archreview-r31 R31-10; calculatorbound). Technique: property over
    /// sequences of every edit there is, from displays at a few characters
    /// below the bound -- ones or an answer and operators after it, grouped
    /// or not. Oracle: the evaluation's measure of the equation against the
    /// bound; for a refused edit, the display as it was and an undo that
    /// answers as one made on a copy taken before the edit.
    #[test]
    fn no_edit_passes_the_bound(
        grouping in any::<bool>(),
        answer in any::<bool>(),
        short in 0usize..24,
        sequence in proptest::collection::vec(edits(), 1..8),
    ) {
        let mut editor = if grouping { grouping_editor() } else { blank_editor() };
        if answer {
            editor.set_number(&whole_number(1_234_567));
            let end = editor.display().chars().count();
            editor.replace_text(end..end, &"+".repeat(BOUND - 2 - short));
        } else {
            editor.replace_text(0..0, &"1".repeat(BOUND - short));
        }
        prop_assert_eq!(editor.equation().chars().count(), BOUND - short);
        prop_assert_eq!(editor.answer_span().is_some(), answer);
        for edit in &sequence {
            let before = editor.clone();
            make(&mut editor, edit);
            prop_assert!(
                editor.equation().chars().count() <= BOUND,
                "{edit:?} left {} characters",
                editor.equation().chars().count()
            );
            // An admitted edit that changes the text takes a snapshot, which
            // empties the status line, so that "Expression is too long"
            // after it is its refusal, a second one in a row too, or no
            // change at all. Undo and redo show the status their snapshot
            // holds, which may be an earlier refusal's, and a selection, the
            // number mode and the grouping leave the status as it was: their
            // refusals, where they have any, are the unit tests'.
            let keeps_status = matches!(
                edit,
                Edit::Undo | Edit::Redo | Edit::Select(..) | Edit::Mode(_) | Edit::Grouping(_)
            );
            let refused = !keeps_status && status_words(&editor) == "Expression is too long";
            if refused {
                prop_assert_eq!(Visible::of(&editor), Visible::of(&before), "{:?} refused", edit);
                let mut undone = before.clone();
                undone.undo();
                editor.undo();
                prop_assert_eq!(Visible::of(&editor), Visible::of(&undone), "undo after {:?}", edit);
            }
        }
    }
}
