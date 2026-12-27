// SPDX-License-Identifier: GPL-3.0-or-later

//! An expression typed into the atomos Calculator, evaluated by
//! `atomos-calculator-model` (CONTRIBUTING.md 7: every parser boundary).
//! What is checked, and nothing more:
//!
//! - the text is lexed, parsed and evaluated under the search budget at 256
//!   bits: it ends in a value or an error, never in a panic; an error's
//!   span lies within the text; where it took more steps than the budget
//!   holds, it ended in the budget's failure; a value is written in every
//!   format, each a text or an error, and shown in every form (Q-601): a
//!   fraction or a recurring decimal never marked approximate and read
//!   back as its exact value, a value without its exact rational marked,
//!   an exact value's decimal marked exactly where its digits, read by
//!   this target's own rational arithmetic, are another, and an exact
//!   value's continued fraction whole, its terms folded by this target's
//!   own arithmetic the value, or cut and marked after its bound of terms;
//! - an assignment or a definition it makes is applied and the text
//!   evaluated again with it;
//! - the text is evaluated as the program evaluates it: under
//!   `Limits::interactive()`, at the program's 2000 bits, with a deadline
//!   of half a second, and its value written; that it ends at all is
//!   AFL's timeout to judge;
//! - the text read as the file of kept windows, where it reads, is written
//!   and reads back to the same text; each worksheet's variables read are
//!   written and evaluated by their names, and its definitions taken into a
//!   workspace's scope, whose call graph refuses every circle;
//! - the bytes, read as the keys and buttons a person presses, drive the
//!   display's editor, whose cursor, selection and spans stay within its
//!   text;
//! - the text read as a converter's entry, in the base and a notation the
//!   first byte chooses, is a value or one failure of its kind: empty only
//!   where it is blank, every other failure with a message.
//!
//! The first byte chooses the settings: the base, the angle unit, the
//! format and the word size. The rest is the text and the presses.

use std::time::{Duration, Instant};

use atomos_calculator_model::budget::{Budget, Limits, STACK_BYTES};
use atomos_calculator_model::editor::{CursorGravity, Editor, NumberMode};
use atomos_calculator_model::equation::{self, ENGLISH_KEYWORDS, Effect, Environment, Settings};
use atomos_calculator_model::error::Kind;
use atomos_calculator_model::form::{Form, Shown, TERM_BOUND};
use atomos_calculator_model::functions::Functions;
use atomos_calculator_model::number::{AngleUnit, DEFAULT_PRECISION, Number, literal};
use atomos_calculator_model::serialiser::{Format, Serialiser};
use atomos_calculator_model::units::Units;
use atomos_calculator_model::units::value::{self, Notation};
use atomos_calculator_model::variables::Variables;
use atomos_calculator_model::workspace::scope::{Reading, Scope};
use atomos_calculator_model::workspace::worksheet;
use atomos_multiprecision::{Integer, Rational};

/// The precision the runs evaluate at: below the program's 2000 bits, so a
/// run stays fast, and above a double's, so the paths of exact and rounded
/// arithmetic both run.
const FUZZ_PRECISION: u32 = 256;

/// How long an evaluation at the program's bounds may run before its
/// deadline ends it, as a person ends one by cancelling.
const PROGRAM_DEADLINE: Duration = Duration::from_millis(500);

/// The variables of a worksheet that are written and evaluated.
const STORED_VARIABLES: usize = 8;

/// The settings the first byte chooses.
fn settings_of(selector: u8) -> (Settings, Format) {
    let base = [2, 8, 10, 16][usize::from(selector & 0b11)];
    let angle = [AngleUnit::Radians, AngleUnit::Degrees, AngleUnit::Gradians]
        [usize::from((selector >> 2) % 3)];
    let format = [
        Format::Automatic,
        Format::Fixed,
        Format::Scientific,
        Format::Engineering,
    ][usize::from((selector >> 4) & 0b11)];
    let settings = Settings {
        base,
        word_size: [8, 16, 32, 64][usize::from(selector >> 6)],
        angle,
        precision: FUZZ_PRECISION,
    };
    (settings, format)
}

/// One evaluation: the error's span within the input, the value written in
/// every format; the effect, if any, returned.
fn evaluate_once(
    expression: &str,
    environment: &Environment<'_>,
    format: Format,
) -> Option<Effect> {
    let mut budget = Budget::new(Limits::search());
    let _ = equation::tokens(expression, environment, &mut budget);
    let mut budget = Budget::new(Limits::search());
    let outcome = equation::evaluate(expression, environment, None, &mut budget);
    assert!(
        budget.steps() <= Limits::search().steps
            || outcome
                .as_ref()
                .is_err_and(|error| error.kind == Kind::ResourceLimit),
        "{} steps beyond the budget ended in no failure of it",
        budget.steps()
    );
    match outcome {
        Err(error) => {
            if let Some(span) = &error.span {
                let length = expression.chars().count();
                assert!(
                    span.start <= span.end && span.end <= length,
                    "the span {span:?} lies within the {length} characters"
                );
            }
            assert!(
                !error.text.to_string().is_empty(),
                "an error says what failed"
            );
            None
        }
        Ok(evaluation) => {
            for chosen in [format, Format::Automatic, Format::Fixed, Format::Scientific] {
                let mut serialiser = Serialiser::new(chosen, environment.settings.base, 9);
                serialiser.representation_base = evaluation.representation_base;
                let mut writing = Budget::new(Limits::search());
                if let Ok(text) = serialiser.write(&evaluation.value, &mut writing) {
                    assert!(!text.is_empty(), "a value is written as something");
                }
                let _ = serialiser.write_dms(&evaluation.value, &mut writing);
                for form in Form::ALL {
                    if let Ok(shown) = serialiser.show(&evaluation.value, form, &mut writing) {
                        shown_as_its_value(&serialiser, &evaluation.value, &shown);
                    }
                }
            }
            evaluation.effect
        }
    }
}

/// A value shown in a form is the value (Q-601): a fraction or a recurring
/// decimal is exact and reads back as the value's exact rational; a value
/// without its exact rational is marked; a decimal of an exact value,
/// written in decimal, is marked exactly where its digits -- read by
/// [`decimal_value`], this target's own reading, not the serialiser's --
/// are another value; and an exact value's continued fraction is unmarked
/// and its terms, folded by [`continued_fraction_value`], are the value,
/// unless it is cut, marked, after [`TERM_BOUND`] terms.
fn shown_as_its_value(serialiser: &Serialiser, value: &Number, shown: &Shown) {
    assert!(!shown.text.is_empty(), "a value is shown as something");
    let precision = value.precision();
    if shown.form == Form::ContinuedFraction && value.exact().is_some() {
        let cut = shown.text.strip_suffix(", \u{2026}]");
        assert_eq!(
            shown.approximate,
            cut.is_some(),
            "an exact value's continued fraction is marked exactly where cut"
        );
        match cut {
            Some(terms) => assert_eq!(
                terms.split([';', ',']).count(),
                TERM_BOUND,
                "{:?} is cut at the bound",
                shown.text
            ),
            None => assert_eq!(
                continued_fraction_value(&shown.text).as_ref(),
                value.exact(),
                "{:?} folds to its value",
                shown.text
            ),
        }
    } else if shown.form.is_exact() {
        assert!(
            !shown.approximate,
            "a fraction or a recurring decimal is exact"
        );
        let read = literal::read(&shown.text, 10, precision)
            .ok()
            .and_then(|number| number.exact().cloned());
        assert_eq!(
            read.as_ref(),
            value.exact(),
            "{:?} reads back as its value",
            shown.text
        );
    } else if value.is_finite() {
        match value.exact() {
            None => assert!(
                shown.approximate,
                "{:?}, a value without its exact rational, is marked",
                shown.text
            ),
            Some(exact) if serialiser.base == 10 && serialiser.representation_base == 10 => {
                if let Some(digits) = decimal_value(serialiser, &shown.text) {
                    assert_eq!(
                        shown.approximate,
                        digits != *exact,
                        "{:?} is marked where its digits are not its value",
                        shown.text
                    );
                }
            }
            Some(_) => {}
        }
    }
}

/// The value of a continued fraction as the serialiser writes it,
/// `[a; b, c]` with a minus sign U+2212 on the first term, folded from its
/// last term by rational arithmetic; nothing for any other text.
fn continued_fraction_value(text: &str) -> Option<Rational> {
    let inner = text.strip_prefix('[')?.strip_suffix(']')?;
    let (first, rest) = inner.split_once("; ").unwrap_or((inner, ""));
    let integer = |term: &str| {
        let (negative, digits) = match term.strip_prefix('\u{2212}') {
            Some(digits) => (true, digits),
            None => (false, term),
        };
        let value = Integer::read(digits, 10).ok()?;
        Some(if negative { -value } else { value })
    };
    let mut terms = vec![integer(first)?];
    if !rest.is_empty() {
        for term in rest.split(", ") {
            terms.push(integer(term)?);
        }
    }
    let last = Rational::from(terms.pop()?);
    Some(terms.into_iter().rev().fold(last, |value, term| {
        Rational::from(term) + value.reciprocal()
    }))
}

/// The value a decimal stands for, read by rational arithmetic: a sign
/// (U+2212), digits with the serialiser's group separator between them,
/// its radix and digits, and `\u{d7}10` with a superscript exponent of at
/// most 4096; nothing for any other text.
fn decimal_value(serialiser: &Serialiser, text: &str) -> Option<Rational> {
    const SUPERSCRIPTS: [char; 10] = [
        '\u{2070}', '\u{b9}', '\u{b2}', '\u{b3}', '\u{2074}', '\u{2075}', '\u{2076}', '\u{2077}',
        '\u{2078}', '\u{2079}',
    ];
    let (mantissa, exponent) = text.split_once("\u{d7}10").unwrap_or((text, ""));
    let (negative, mantissa) = match mantissa.strip_prefix('\u{2212}') {
        Some(rest) => (true, rest),
        None => (false, mantissa),
    };
    let separator = serialiser.group_separator();
    let mantissa: String = mantissa.chars().filter(|c| *c != separator).collect();
    let (whole, fraction) = mantissa
        .split_once(serialiser.radix)
        .unwrap_or((&mantissa, ""));
    let decimal = |part: &str| part.chars().all(|c| c.is_ascii_digit());
    if whole.is_empty() || !decimal(whole) || !decimal(fraction) {
        return None;
    }
    let (exponent_negative, exponent) = match exponent.strip_prefix('\u{207b}') {
        Some(rest) => (true, rest),
        None => (false, exponent),
    };
    let mut places: i64 = 0;
    for digit in exponent.chars() {
        let value = SUPERSCRIPTS.iter().position(|c| *c == digit)?;
        places = places * 10 + i64::try_from(value).ok()?;
        if places > 4096 {
            return None;
        }
    }
    let places =
        if exponent_negative { -places } else { places } - i64::try_from(fraction.len()).ok()?;
    let digits = Rational::from(Integer::read(&format!("{whole}{fraction}"), 10).ok()?);
    let power = Rational::from(Integer::natural_power(
        10,
        u32::try_from(places.unsigned_abs()).ok()?,
    )?);
    let magnitude = if places < 0 {
        digits / power
    } else {
        digits * power
    };
    Some(if negative { -magnitude } else { magnitude })
}

/// The expression evaluated, its effect applied, and evaluated again.
fn exercise_expression(selector: u8, expression: &str) {
    let (settings, format) = settings_of(selector);
    let units = Units::english();
    let mut variables = Variables::new();
    let mut functions = Functions::new();
    let effect = evaluate_once(
        expression,
        &Environment {
            settings,
            variables: &variables,
            functions: &functions,
            units: &units,
            answer: None,
            keywords: ENGLISH_KEYWORDS,
        },
        format,
    );
    match effect {
        None => return,
        Some(Effect::Assignment { name, value }) => {
            variables.set(&name, value);
        }
        Some(Effect::Definition(function)) => {
            if functions.define(function).is_err() {
                return;
            }
        }
    }
    let _ = evaluate_once(
        expression,
        &Environment {
            settings,
            variables: &variables,
            functions: &functions,
            units: &units,
            answer: None,
            keywords: ENGLISH_KEYWORDS,
        },
        format,
    );
}

/// The text evaluated as the program evaluates it: the interactive bounds,
/// the program's precision, and a deadline in place of the person who
/// cancels; its value written.
fn evaluate_as_the_program(selector: u8, expression: &str) {
    let (settings, format) = settings_of(selector);
    let settings = Settings {
        precision: DEFAULT_PRECISION,
        ..settings
    };
    let units = Units::english();
    let variables = Variables::new();
    let functions = Functions::new();
    let environment = Environment {
        settings,
        variables: &variables,
        functions: &functions,
        units: &units,
        answer: None,
        keywords: ENGLISH_KEYWORDS,
    };
    let mut budget = Budget::new(Limits::interactive()).until(Instant::now() + PROGRAM_DEADLINE);
    if let Ok(evaluation) = equation::evaluate(expression, &environment, None, &mut budget) {
        let mut serialiser = Serialiser::new(format, settings.base, 9);
        serialiser.representation_base = evaluation.representation_base;
        let _ = serialiser.write(&evaluation.value, &mut budget);
    }
}

/// Each of the first variables a worksheet holds, written and evaluated by
/// its name, as the program shows and uses them.
fn use_stored_variables(variables: &Variables) {
    let functions = Functions::new();
    let units = Units::english();
    let environment = Environment {
        settings: Settings {
            precision: FUZZ_PRECISION,
            ..Settings::default()
        },
        variables,
        functions: &functions,
        units: &units,
        answer: None,
        keywords: ENGLISH_KEYWORDS,
    };
    for (name, value) in variables.iter().take(STORED_VARIABLES) {
        let serialiser = Serialiser::new(Format::Automatic, 10, 9);
        let _ = serialiser.write(value, &mut Budget::new(Limits::search()));
        let _ = equation::evaluate(name, &environment, None, &mut Budget::new(Limits::search()));
    }
}

/// The text read as the file of kept windows: what reads is written, and
/// what is written reads back to the same text; each worksheet's variables
/// are used, and its definitions taken into a scope.
fn exercise_worksheets(text: &str) {
    let Ok(windows) = worksheet::read_windows_text(text) else {
        return;
    };
    let written = worksheet::windows_text(&windows);
    let again = worksheet::read_windows_text(&written);
    assert_eq!(
        again.map(|windows| worksheet::windows_text(&windows)).ok(),
        Some(written),
        "windows written read back whole"
    );
    let units = Units::english();
    let reading = Reading {
        settings: Settings {
            precision: FUZZ_PRECISION,
            ..Settings::default()
        },
        units: &units,
        keywords: ENGLISH_KEYWORDS,
    };
    for sheet in windows.iter().flat_map(|window| &window.sheets) {
        use_stored_variables(&sheet.variables);
        let mut scope = Scope::new();
        scope.restore(sheet.definitions.clone(), &reading);
        assert!(
            scope.definitions().len() <= sheet.definitions.len(),
            "a scope holds no definition its worksheet did not"
        );
        // No circle of calls is taken, so no call of a function parsed
        // recurses until the call depth stops it -- where fewer functions
        // than the depth allows are defined, so that no chain without a
        // circle reaches it either.
        let environment = scope.environment(&reading, None);
        let functions = scope.functions().user_functions().count();
        let depth = Limits::search().call_depth;
        for function in scope
            .functions()
            .user_functions()
            .take(STORED_VARIABLES)
            .filter(|_| functions < depth)
        {
            let zeros = vec!["0"; function.definition().parameters.len()].join(";");
            let call = format!("{}({zeros})", function.name());
            let mut budget = Budget::new(Limits::search());
            if let Err(error) = equation::evaluate(&call, &environment, None, &mut budget) {
                assert!(
                    error.text.message != atomos_calculator_model::text::FUNCTION_RECURSION,
                    "{call} recursed: a circle of calls was taken"
                );
            }
        }
    }
}

/// What the symbol key of a press inserts.
const SYMBOLS: &[&str] = &[
    "+", "\u{2212}", "\u{d7}", "\u{f7}", "^", "(", ")", "%", "!", "x", "\u{3c0}", "e", "i", "=",
    " mod ", " in ", "km", "\u{b0}", ";", "@", "f(x)=", "\u{221a}", "|",
];

/// The functions a press inserts.
const FUNCTION_NAMES: &[&str] = &["sin", "cos", "ln", "log", "abs", "ncr", "sum", "x"];

/// The editor's cursor, selection and spans all lie within its text.
fn assert_within(editor: &Editor) {
    let length = editor.display().chars().count();
    assert!(editor.cursor() <= length, "the cursor lies within the text");
    for span in [
        editor.selection(),
        editor.answer_span(),
        editor.error_span(),
    ]
    .into_iter()
    .flatten()
    {
        assert!(
            span.start <= span.end && span.end <= length,
            "the span {span:?} lies within the {length} characters"
        );
    }
}

/// One press of a key or a button, of a byte and the byte after it.
fn press(editor: &mut Editor, operation: u8, argument: u8, environment: &Environment<'_>) {
    let length = editor.display().chars().count() + 1;
    let index = usize::from(argument);
    match operation % 30 {
        0 => editor.insert_digit(u32::from(argument % 16)),
        1 => editor.insert_numeric_point(),
        2 => editor.insert(SYMBOLS[index % SYMBOLS.len()]),
        3 => editor.insert_subtract(),
        4 => editor.insert_square(),
        5 => editor.insert_nth_root(),
        6 => editor.insert_logarithm(),
        7 => editor.insert_function(
            FUNCTION_NAMES[index % FUNCTION_NAMES.len()],
            argument >= 128,
        ),
        8 => editor.insert_brackets('(', ')'),
        9 => editor.insert_exponent(["", "10", "e"][index % 3]),
        10 => editor.backspace(),
        11 => editor.delete_next(),
        12 => editor.clear(),
        13 => editor.undo(),
        14 => editor.redo(),
        15 => editor.select(index % length, (index / 3) % length),
        16 => editor.place_cursor(index % length),
        17 => editor.set_number_mode(
            [
                NumberMode::Normal,
                NumberMode::Superscript,
                NumberMode::Subscript,
            ][index % 3],
        ),
        18 => editor.set_base([2, 8, 10, 16][index % 4]),
        19 => editor.set_format(
            [
                Format::Automatic,
                Format::Fixed,
                Format::Scientific,
                Format::Engineering,
            ][index % 4],
        ),
        20 => editor.set_word_size([8, 16, 32, 64][index % 4]),
        21 => editor.toggle_bit(u32::from(argument % 64)),
        22 => {
            let copied = editor.copy_text();
            editor.paste(&copied);
        }
        23 => editor.set_number(&Number::integer(FUZZ_PRECISION, i64::from(argument) - 128)),
        24 => editor.set_number_as_input(&Number::fraction(FUZZ_PRECISION, 1, i64::from(argument))),
        25 => editor.insert_alpha(["x", "rand", "ans"][index % 3]),
        26 => editor.insert_symbol("\u{221a}", argument.is_multiple_of(2)),
        27 => {
            editor.remove_trailing_spaces();
            editor.set_accuracy(index % 20);
            editor.set_show_separators(argument.is_multiple_of(2));
            editor.set_show_zeroes(argument.is_multiple_of(3));
        }
        28 => editor.insert_between(
            "(",
            ")",
            [
                CursorGravity::Before,
                CursorGravity::Start,
                CursorGravity::End,
                CursorGravity::After,
            ][index % 4],
        ),
        _ => {
            let mut budget = Budget::new(Limits::search());
            let typed = editor.equation();
            if let Ok(evaluation) = equation::evaluate(&typed, environment, None, &mut budget) {
                editor.set_number(&evaluation.value);
            }
        }
    }
    assert_within(editor);
}

/// The text read as a converter's entry: in the base the first byte chooses,
/// in the C locale's notation or the German one.
fn exercise_converter_value(selector: u8, text: &str) {
    let (settings, _) = settings_of(selector);
    let notation = if selector.is_multiple_of(2) {
        Notation {
            radix: '.',
            separator: ' ',
        }
    } else {
        Notation {
            radix: ',',
            separator: '.',
        }
    };
    match value::read(text, notation, settings.base, FUZZ_PRECISION) {
        Ok(_) => {}
        Err(value::Error::Empty) => assert!(
            text.chars()
                .all(|character| character.is_whitespace() || character == notation.separator),
            "only a blank entry is empty: {text:?}"
        ),
        Err(failure) => assert!(failure.text().is_some(), "{failure:?} says what failed"),
    }
}

/// The bytes as presses, two a press, on an editor of the settings.
fn exercise_editor(selector: u8, presses: &[u8]) {
    let (settings, format) = settings_of(selector);
    let units = Units::english();
    let variables = Variables::new();
    let functions = Functions::new();
    let environment = Environment {
        settings,
        variables: &variables,
        functions: &functions,
        units: &units,
        answer: None,
        keywords: ENGLISH_KEYWORDS,
    };
    let mut editor = Editor::new(settings, Serialiser::new(format, settings.base, 9));
    for pair in presses.chunks(2).take(512) {
        press(
            &mut editor,
            pair[0],
            pair.get(1).copied().unwrap_or(0),
            &environment,
        );
    }
}

/// One run, on a thread of the engine's stack, as the program evaluates.
fn exercise(data: &[u8]) {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    let presses = rest.to_vec();
    let text = String::from_utf8_lossy(rest).into_owned();
    let run = std::thread::Builder::new()
        .stack_size(STACK_BYTES)
        .spawn(move || {
            exercise_expression(selector, &text);
            evaluate_as_the_program(selector, &text);
            exercise_worksheets(&text);
            exercise_converter_value(selector, &text);
            exercise_editor(selector, &presses);
        });
    match run.map(std::thread::JoinHandle::join) {
        Ok(Ok(())) => {}
        Ok(Err(panic)) => std::panic::resume_unwind(panic),
        Err(error) => panic!("the engine's thread starts: {error}"),
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("evaluate_expression: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
