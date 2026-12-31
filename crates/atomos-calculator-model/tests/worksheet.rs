// SPDX-License-Identifier: GPL-3.0-or-later

//! The worksheet and the file of kept windows: every entry written and read
//! back exactly -- complex values and long fractions, an `=` or `@` in a
//! description, a tab or line end in any field -- an entry out of its place
//! or range refused by its line, a write atomic and its directory private
//! (the porting specification, 7.2, 7.3 and 13 #25; the owner's decision
//! Q6 of 2026-12-20).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use atomos_calculator_model::budget::{Budget, Limits};
use atomos_calculator_model::form::{Form, Shown};
use atomos_calculator_model::functions::user::Definition;
use atomos_calculator_model::history::Calculation;
use atomos_calculator_model::number::{AngleUnit, DEFAULT_PRECISION, EXACT_BITS, Number};
use atomos_calculator_model::serialiser::{Format, Serialiser};
use atomos_calculator_model::variables::Variables;
use atomos_calculator_model::workspace::scope::MOST_FUNCTIONS;
use atomos_calculator_model::workspace::view::View;
use atomos_calculator_model::workspace::worksheet::{
    self, Conversion, Error, KeptWindow, Known, LARGEST_FILE, MOST_TABS, WINDOWS_HEADER, Worksheet,
};
use atomos_multiprecision::{Complex, Float, Integer, Rational};
use proptest::prelude::*;
use tempfile::TempDir;

/// A directory of the test's own under the target directory.
fn scratch() -> TempDir {
    tempfile::Builder::new()
        .prefix("worksheet-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// A file in a directory that does not yet exist.
fn nested_file(directory: &Path) -> PathBuf {
    directory.join("calculator").join("windows")
}

/// Whether two numbers are equal in value, precision and exactness.
fn same_number(left: &Number, right: &Number) -> bool {
    left.equals(right) && left.precision() == right.precision() && left.exact() == right.exact()
}

/// A calculation whose answer is shown as a decimal that is its value, its
/// exact value not kept.
fn decimal(equation: impl Into<String>, answer: impl Into<String>) -> Calculation {
    let shown = Shown {
        text: answer.into(),
        ..Shown::default()
    };
    Calculation::new(equation, shown, None)
}

/// A definition of the parts given.
fn definition_of(
    name: &str,
    parameters: &[&str],
    expression: &str,
    description: &str,
    base: u32,
) -> Definition {
    Definition {
        name: name.to_owned(),
        parameters: parameters
            .iter()
            .map(|parameter| (*parameter).to_owned())
            .collect(),
        expression: expression.to_owned(),
        description: description.to_owned(),
        base,
    }
}

/// One window of one tab of `sheet`.
fn one_window(sheet: Worksheet) -> Vec<KeptWindow> {
    vec![KeptWindow {
        selected: 0,
        sheets: vec![sheet],
    }]
}

/// The one worksheet of a file of one window of one tab.
fn only_sheet(text: &str) -> Worksheet {
    let mut windows = worksheet::read_windows_text(text)
        .unwrap_or_else(|error| panic!("{}: {text:?}", atomos_error::said(&error)));
    assert_eq!(windows.len(), 1, "{text:?}");
    let mut window = windows.remove(0);
    assert_eq!(window.sheets.len(), 1, "{text:?}");
    window.sheets.remove(0)
}

/// The worksheet written as a file of one window of one tab, and read back.
fn round_trip(sheet: Worksheet) -> Worksheet {
    only_sheet(&worksheet::windows_text(&one_window(sheet)))
}

/// What a worksheet reads with its entries after a window and a sheet.
fn with_entries(entries: &str) -> String {
    format!("{WINDOWS_HEADER}\nwindow\t0\nsheet\n{entries}")
}

#[test]
fn variables_are_read_back_exactly_as_written() {
    let mut variables = Variables::new();
    let third = Rational::fraction(Integer::from(1), Integer::from(3));
    variables.set("third", Number::of_rational(2000, third));
    let pi = Float::pi(300);
    variables.set(
        "z",
        Number::of_complex(Complex::with_rounded_parts(300, &pi, &Float::from(-2.5))),
    );
    // A name holds no space or control character, but any other letter,
    // the escape's backslash among them.
    variables.set("back\\slash\u{3c0}", Number::integer(64, -7));
    let read = round_trip(Worksheet {
        variables: variables.clone(),
        ..Worksheet::default()
    });
    assert_eq!(read.variables.iter().count(), 3);
    for (name, value) in variables.iter() {
        let found = read
            .variables
            .get(name)
            .unwrap_or_else(|| panic!("{name:?} is read back"));
        assert!(same_number(found, value), "{name:?}");
    }
}

#[test]
fn every_entry_of_a_worksheet_is_read_back_as_written() {
    let sheet = Worksheet {
        view: View::Programming,
        keypad: false,
        angle: AngleUnit::Gradians,
        base: 16,
        word_size: 8,
        conversion: Conversion {
            category: "length".to_owned(),
            sources: vec!["degree".to_owned(), "metre".to_owned()],
            targets: vec![],
        },
        variables: Variables::new(),
        definitions: vec![
            definition_of("add", &["x", "y"], "x+y", "a = b @ c", 10),
            definition_of("seven", &[], "7", "", 16),
            definition_of("lines", &["t"], "t\u{d7}2", "one\ttwo\nthree\\", 2),
        ],
        calculations: vec![decimal("1+1", "2"), decimal("x\t=\n3", "3\\")],
    };
    let read = round_trip(sheet.clone());
    assert_eq!(read.view, View::Programming);
    assert!(!read.keypad);
    assert_eq!(read.angle, AngleUnit::Gradians);
    assert_eq!((read.base, read.word_size), (16, 8));
    assert_eq!(read.conversion, sheet.conversion);
    assert_eq!(read.definitions, sheet.definitions);
    assert_eq!(read.calculations, sheet.calculations);
    assert_eq!(read.text(), sheet.text());
}

#[test]
fn a_worksheet_without_entries_is_the_default_one() {
    let read = only_sheet(&with_entries(""));
    let default = Worksheet::default();
    assert_eq!(read.text(), default.text());
    assert_eq!(default.view, View::Basic);
    assert!(default.keypad);
    assert_eq!(default.angle, AngleUnit::Degrees);
    assert_eq!((default.base, default.word_size), (10, 64));
    assert_eq!(default.conversion.category, "angle");
    assert_eq!(default.conversion.sources, ["degree"]);
    assert_eq!(default.conversion.targets, ["radian"]);
}

#[test]
fn windows_and_their_tabs_are_read_back_in_order() {
    let tab = |view| Worksheet {
        view,
        ..Worksheet::default()
    };
    let windows = vec![
        KeptWindow {
            selected: 1,
            sheets: vec![tab(View::Scientific), tab(View::Conversion)],
        },
        KeptWindow {
            selected: 0,
            sheets: vec![tab(View::Financial)],
        },
    ];
    let text = worksheet::windows_text(&windows);
    let read = worksheet::read_windows_text(&text)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let shape: Vec<(usize, Vec<View>)> = read
        .iter()
        .map(|window| {
            (
                window.selected,
                window.sheets.iter().map(|sheet| sheet.view).collect(),
            )
        })
        .collect();
    assert_eq!(
        shape,
        [
            (1, vec![View::Scientific, View::Conversion]),
            (0, vec![View::Financial]),
        ]
    );
    assert_eq!(worksheet::windows_text(&read), text);
    assert_eq!(
        worksheet::read_windows_text(&format!("{WINDOWS_HEADER}\n"))
            .map(|read| read.len())
            .ok(),
        Some(0),
        "a file without windows keeps none"
    );
}

#[test]
fn a_file_is_written_atomically_into_a_private_directory() {
    let directory = scratch();
    let path = nested_file(directory.path());
    worksheet::write_windows(&path, &one_window(Worksheet::default()))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    worksheet::write_windows(&path, &[])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let text =
        fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(text, format!("{WINDOWS_HEADER}\n"), "replaced whole");
    let parent = path.parent().unwrap_or(&path);
    let entries = fs::read_dir(parent).map(Iterator::count).ok();
    assert_eq!(entries, Some(1), "only the file itself");
    let mode = fs::metadata(parent).map_or_else(
        |error| panic!("{}", atomos_error::said(&error)),
        |metadata| metadata.permissions().mode() & 0o777,
    );
    assert_eq!(mode, 0o700, "the directory is its owner's alone");
    let mode = fs::metadata(&path).map_or_else(
        |error| panic!("{}", atomos_error::said(&error)),
        |metadata| metadata.permissions().mode() & 0o777,
    );
    assert_eq!(mode, 0o600, "the file is its owner's alone");
    let read = worksheet::read_windows(&path);
    assert!(read.is_ok_and(|windows| windows.is_empty()));
}

#[test]
fn windows_larger_than_a_file_even_without_calculations_are_not_written() {
    let directory = scratch();
    let path = directory.path().join("windows");
    worksheet::write_windows(&path, &one_window(Worksheet::default()))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let before = fs::read_to_string(&path).ok();
    let largest = usize::try_from(LARGEST_FILE).unwrap_or(usize::MAX);
    let large = Worksheet {
        definitions: vec![definition_of("f", &["x"], "x", &"d".repeat(largest), 10)],
        ..Worksheet::default()
    };
    let refused = worksheet::write_windows(&path, &one_window(large));
    assert!(matches!(refused, Err(Error::TooLarge)), "{refused:?}");
    assert_eq!(fs::read_to_string(&path).ok(), before, "the file is left");
}

#[test]
fn windows_as_large_as_a_file_are_written_whole() {
    let directory = scratch();
    let path = directory.path().join("windows");
    let largest = usize::try_from(LARGEST_FILE).unwrap_or(usize::MAX);
    let with_answer = |answer: String| {
        one_window(Worksheet {
            calculations: vec![decimal("1", "1"), decimal("2", answer)],
            ..Worksheet::default()
        })
    };
    let short = worksheet::windows_text(&with_answer(String::new())).len();
    let windows = with_answer("2".repeat(largest - short));
    assert_eq!(worksheet::windows_text(&windows).len(), largest);
    worksheet::write_windows(&path, &windows)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let read = worksheet::read_windows(&path)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        read[0].sheets[0].calculations.len(),
        2,
        "nothing was left out"
    );
}

#[test]
fn windows_larger_than_a_file_are_written_without_their_oldest_calculations() {
    // Five calculations of a quarter of the file each, and a variable at
    // the highest precision: the newest three fit, and the variable stays.
    let directory = scratch();
    let path = directory.path().join("windows");
    let quarter = usize::try_from(LARGEST_FILE / 4).unwrap_or(usize::MAX);
    let mut variables = Variables::new();
    let highest = Float::pi(atomos_calculator_model::number::MAXIMUM_PRECISION);
    variables.set(
        "kept",
        Number::of_complex(Complex::with_rounded_parts(
            atomos_calculator_model::number::MAXIMUM_PRECISION,
            &highest,
            &highest,
        )),
    );
    let windows = one_window(Worksheet {
        variables: variables.clone(),
        calculations: (0..5)
            .map(|number| decimal(number.to_string(), "7".repeat(quarter)))
            .collect(),
        ..Worksheet::default()
    });
    worksheet::write_windows(&path, &windows)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(fs::metadata(&path).is_ok_and(|file| file.len() <= LARGEST_FILE));
    let read = worksheet::read_windows(&path)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let sheet = &read[0].sheets[0];
    let equations: Vec<&str> = sheet
        .calculations
        .iter()
        .map(|calculation| calculation.equation.as_str())
        .collect();
    assert_eq!(equations, ["2", "3", "4"], "the newest that fit");
    let found = sheet.variables.get("kept").cloned();
    let value = variables.get("kept").cloned();
    assert!(
        found
            .zip(value)
            .is_some_and(|(found, value)| same_number(&found, &value))
    );
}

#[test]
fn a_new_file_that_cannot_be_made_leaves_the_file_as_it_was() {
    let directory = scratch();
    let folder = directory.path().join("kept");
    let path = folder.join("windows");
    worksheet::write_windows(&path, &one_window(Worksheet::default()))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let before = fs::read_to_string(&path).ok();
    // A directory no new file can be made in.
    let permitted = |mode| {
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the directory this test's file was written in, closed to provoke"
        )]
        fs::set_permissions(&folder, fs::Permissions::from_mode(mode))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    };
    permitted(0o500);
    let refused = worksheet::write_windows(&path, &one_window(Worksheet::default()));
    permitted(0o700);
    assert!(matches!(refused, Err(Error::File { .. })), "{refused:?}");
    assert_eq!(fs::read_to_string(&path).ok(), before);
}

#[test]
fn more_tabs_than_a_file_holds_are_refused() {
    let tabs = |count: usize| format!("{WINDOWS_HEADER}\nwindow\t0\n{}", "sheet\n".repeat(count));
    let read = worksheet::read_windows_text(&tabs(MOST_TABS));
    assert!(read.is_ok_and(|windows| windows[0].sheets.len() == MOST_TABS));
    let refused = worksheet::read_windows_text(&tabs(MOST_TABS + 1));
    assert!(matches!(refused, Err(Error::Entry { line }) if line == MOST_TABS + 3));
}

/// A window of `tabs` empty tabs, the selection given.
fn window_of_tabs(selected: usize, tabs: usize) -> KeptWindow {
    KeptWindow {
        selected,
        sheets: vec![Worksheet::default(); tabs],
    }
}

#[test]
fn windows_a_file_cannot_say_are_not_written() {
    // Written, each would make a file the next start refuses and sets
    // aside whole, with every tab in it.
    let directory = scratch();
    let path = directory.path().join("windows");
    let kept = vec![window_of_tabs(0, 1)];
    worksheet::write_windows(&path, &kept)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let before = fs::read_to_string(&path).ok();
    let half = MOST_TABS / 2;
    let full = vec![window_of_tabs(0, half), window_of_tabs(0, MOST_TABS - half)];
    let written = worksheet::write_windows(&path, &full);
    assert!(written.is_ok(), "{written:?}");
    let read = worksheet::read_windows(&path);
    assert!(read.is_ok_and(|windows| windows[1].sheets.len() == MOST_TABS - half));
    worksheet::write_windows(&path, &kept)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let over = vec![
        window_of_tabs(0, half),
        window_of_tabs(0, MOST_TABS - half + 1),
    ];
    let error = worksheet::write_windows(&path, &over).err();
    let said = error
        .as_ref()
        .map_or_else(String::new, |error| atomos_error::said(error));
    assert!(
        matches!(error, Some(Error::TooManyTabs { count }) if count == MOST_TABS + 1),
        "{said}"
    );
    assert!(said.contains("257 tabs, more than the 256"), "{said}");
    assert_eq!(fs::read_to_string(&path).ok(), before, "{said}");
    for (unsayable, what) in [
        (window_of_tabs(1, 1), "no tab selected"),
        (window_of_tabs(0, 0), "no tab"),
    ] {
        let windows = [window_of_tabs(0, 1), unsayable];
        let error = worksheet::write_windows(&path, &windows).err();
        let said = error
            .as_ref()
            .map_or_else(String::new, |error| atomos_error::said(error));
        assert!(
            matches!(error, Some(Error::Window { position: 1 })),
            "{what}: {said}"
        );
        assert!(
            said.contains("window 1 has no tab, or none selected"),
            "{said}"
        );
        assert_eq!(fs::read_to_string(&path).ok(), before, "{what}");
    }
}

proptest! {
    // Fewer than the tier's count: each case writes a file of up to
    // three windows and 420 tabs on disk and reads it back.
    #![proptest_config(atomos_testkit::properties::with_cases(64))]

    #[test]
    fn what_the_writer_takes_the_reader_reads_back(
        shapes in prop::collection::vec(
            (0_usize..4, prop_oneof![Just(0_usize), 1_usize..=140]),
            0..=3,
        ),
    ) {
        let windows: Vec<KeptWindow> = shapes
            .iter()
            .map(|&(selected, tabs)| window_of_tabs(selected, tabs))
            .collect();
        let directory = scratch();
        let path = directory.path().join("windows");
        match worksheet::write_windows(&path, &windows) {
            Ok(()) => {
                let read = worksheet::read_windows(&path)
                    .map_err(|error| atomos_error::said(&error));
                prop_assert!(read.is_ok(), "{read:?}");
                let read = read.unwrap_or_default();
                prop_assert_eq!(read.len(), windows.len());
                for (read, written) in read.iter().zip(&windows) {
                    prop_assert_eq!(
                        (read.selected, read.sheets.len()),
                        (written.selected, written.sheets.len())
                    );
                }
            }
            Err(error) => {
                prop_assert!(
                    matches!(error, Error::TooManyTabs { .. } | Error::Window { .. }),
                    "{}",
                    atomos_error::said(&error)
                );
                prop_assert!(!path.exists(), "a refused write leaves no file");
            }
        }
    }
}

#[test]
fn more_functions_than_a_sheet_holds_are_refused() {
    let functions = |count: usize| {
        let mut entries = String::new();
        for number in 0..count {
            entries.push_str("function\tf");
            entries.push_str(&letters(number));
            entries.push_str("\t10\tx\tx\t\n");
        }
        format!("{WINDOWS_HEADER}\nwindow\t0\nsheet\n{entries}")
    };
    let read = worksheet::read_windows_text(&functions(MOST_FUNCTIONS));
    assert!(read.is_ok_and(|windows| windows[0].sheets[0].definitions.len() == MOST_FUNCTIONS));
    let refused = worksheet::read_windows_text(&functions(MOST_FUNCTIONS + 1));
    assert!(
        matches!(refused, Err(Error::Entry { line }) if line == MOST_FUNCTIONS + 4),
        "{refused:?}"
    );
}

/// A number written in letters, `a` for 0: a name of letters alone.
fn letters(number: usize) -> String {
    let mut written = String::new();
    let mut rest = number;
    loop {
        written.insert(0, char::from(b'a' + u8::try_from(rest % 26).unwrap_or(0)));
        rest /= 26;
        if rest == 0 {
            return written;
        }
    }
}

#[test]
fn a_missing_file_keeps_no_window() {
    let directory = scratch();
    let windows = worksheet::read_windows(&directory.path().join("none"));
    assert!(windows.is_ok_and(|windows| windows.is_empty()));
}

#[test]
fn a_file_of_another_kind_is_refused() {
    for text in [
        "",
        "atomos-calculator variables 1\n",
        "atomos-calculator windows 1\n",
    ] {
        let found = worksheet::read_windows_text(text).err();
        assert!(matches!(found, Some(Error::Header { .. })), "{text:?}");
    }
}

/// Verifies: REQ-SEC-250. Technique: partition -- a first line of another
/// kind, which may be a calculation the person typed, a file that is no
/// regular file, one beyond the bound, and one that cannot be written or
/// read. Oracle: the journal's content rule (CONTRIBUTING §12d): each is
/// said of "the worksheets' file", the first line by its length alone,
/// never by its text nor by the file's path below the person's home.
#[test]
fn a_file_that_does_not_read_is_said_by_its_role_never_by_its_path_or_its_lines() {
    let said = worksheet::read_windows_text("x=1.5\n")
        .err()
        .map_or_else(String::new, |error| atomos_error::said(&error));
    assert_eq!(
        said,
        "the first line, of 5 bytes, is not \"atomos-calculator windows\""
    );
    let directory = scratch();
    let irregular = worksheet::read_windows(directory.path())
        .err()
        .map(|error| error.to_string());
    assert_eq!(
        irregular.as_deref(),
        Some("the worksheets' file is not a regular file")
    );
    let path = directory.path().join("windows");
    fs::write(
        &path,
        "x".repeat(usize::try_from(LARGEST_FILE).unwrap_or(usize::MAX) + 1),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let large = worksheet::read_windows(&path)
        .err()
        .map(|error| error.to_string());
    assert_eq!(
        large.as_deref(),
        Some("the worksheets' file is larger than 67108864 bytes")
    );
    let blocked = directory.path().join("blocked");
    fs::write(&blocked, "a file where a directory belongs")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let unwritten = worksheet::write_windows(&blocked.join("windows"), &[])
        .err()
        .map(|error| error.to_string());
    assert_eq!(unwritten.as_deref(), Some("the worksheets' file"));
}

#[test]
fn damaged_entries_are_refused_by_their_line() {
    let damaged = [
        "variable\tx\texact\t64\tone/third",
        "variable\tx\texact\t0\t1/3",
        "variable\tx\texact\t65537\t1/3",
        "variable\tx\tfloat\t2000\t@Inf@\t0",
        "variable\tx\tfloat\t2000\t0\t-@Inf@",
        "variable\tx\tfloat\t64\t@NaN@\t0",
        "variable\tx\texact\tmany\t1/3",
        "variable\tx\tfloat\t64\tzz\t0",
        "variable\tx\tfloat\t64\t0\tzz",
        "variable\tx\tfloat\t64\t0",
        "variable\tx\tother\t64\t1",
        "variable\tx\\q\texact\t64\t1",
        "variable\t\texact\t64\t1/3",
        "variable\tx y\texact\t64\t1/3",
        "function\t\t10\tx\tx\t",
        "function\tf1\t10\tx\tx\t",
        "function\tf\t10\tx;\tx\t",
        "variable\tx",
        "variable",
        "function\tf\t10\tx\tx",
        "function\tf\tten\tx\tx\t",
        "function\tf\t17\tx\tx\t",
        "function\tf\t1\tx\tx\t",
        "calculation\t1+1",
        "calculation\t1+1\t2",
        "calculation\t1\u{f7}3\t1\u{2044}3\tfraction\texact\t1/3",
        "calculation\t1\u{f7}3\t0.333333333\tdecimal\tnear\t1/3",
        "calculation\t1\u{f7}3\t0.333333333\tdecimal\tapproximate\t1/0",
        "calculation\t1\u{f7}3\t0.333333333\tdecimal\tapproximate\tthird",
        "calculation\t1\u{f7}3\t1\u{2044}3\timproper-fraction\tapproximate\t1/3",
        "calculation\t1\u{f7}3\t1\u{2044}3\timproper-fraction\texact\t",
        "calculation\t7\u{f7}4\t1\u{2009}3\u{2044}4\tmixed-number\texact\t",
        "calculation\t1\u{f7}3\t0.3\u{305}\trecurring-decimal\tapproximate\t1/3",
        "calculation\t1\u{f7}3\t0.3\u{305}\trecurring-decimal\texact\t",
        "calculation\t1\u{f7}3\t0.3\u{305}\trecurring\texact\t1/3",
        "calculation\t1+1\t2\tdecimal\texact\t2\textra",
        "view\tadvanced",
        "view\tkeyboard",
        "view",
        "keypad\tyes",
        "angle\tturns",
        "base\t3",
        "base\tten",
        "word-size\t12",
        "category",
        "category\ta\tb",
        "sheet\tselected",
        "unknown\tentry",
        "",
        "x\\",
        "view\tbasic",
        "angle\tdegrees",
    ];
    for entry in damaged {
        let text = with_entries(&format!("view\tbasic\nangle\tdegrees\n{entry}\n"));
        let found = worksheet::read_windows_text(&text).err();
        assert!(matches!(found, Some(Error::Entry { line: 6 })), "{entry:?}");
    }
}

/// Verifies: REQ-NUM-10, REQ-NUM-3. Technique: boundary. Oracle: specification.
///
/// An exact fraction of the most bits the writer keeps one at is written
/// and read back exact; one a bit beyond it, which no writer wrote, is
/// refused by its line, as is a text longer than any fraction the writer
/// writes, before GMP reads it, and a float text that names a number the
/// exponent range cannot hold, which would read as zero or as an infinity.
#[test]
fn an_exact_fraction_beyond_the_writer_s_bound_is_refused_by_its_line() {
    let at_bound = Rational::from(Integer::power_of_two(EXACT_BITS - 2));
    let mut variables = Variables::new();
    variables.set("x", Number::of_rational(64, at_bound.clone()));
    let read = round_trip(Worksheet {
        variables,
        ..Worksheet::default()
    });
    let found = read
        .variables
        .get("x")
        .unwrap_or_else(|| panic!("the fraction at the bound is read back"));
    assert_eq!(found.exact(), Some(&at_bound));
    let beyond = Integer::power_of_two(EXACT_BITS - 1);
    let too_long = format!("1{}", "0".repeat(1_262_617));
    for fraction in [beyond.to_string(), too_long] {
        let text = with_entries(&format!(
            "view\tbasic\nvariable\tx\texact\t64\t{fraction}\n"
        ));
        let found = worksheet::read_windows_text(&text).err();
        assert!(
            matches!(found, Some(Error::Entry { line: 5 })),
            "{} digits",
            fraction.len()
        );
    }
    for float in ["1@268435456", "1@-268435457"] {
        let text = with_entries(&format!(
            "view\tbasic\nvariable\tx\tfloat\t64\t{float}\t0\n"
        ));
        let found = worksheet::read_windows_text(&text).err();
        assert!(matches!(found, Some(Error::Entry { line: 5 })), "{float}");
    }
}

#[test]
fn windows_and_sheets_out_of_their_place_are_refused_by_their_line() {
    let cases = [
        // A worksheet's entry before any window, and before any sheet.
        (format!("{WINDOWS_HEADER}\nview\tbasic\n"), 2),
        (format!("{WINDOWS_HEADER}\nwindow\t0\nview\tbasic\n"), 3),
        // A sheet before any window.
        (format!("{WINDOWS_HEADER}\nsheet\n"), 2),
        // A window without a tab, before another and at the end.
        (
            format!("{WINDOWS_HEADER}\nwindow\t0\nwindow\t0\nsheet\n"),
            2,
        ),
        (
            format!("{WINDOWS_HEADER}\nwindow\t0\nsheet\nwindow\t0\n"),
            4,
        ),
        // A selected tab the window does not have.
        (format!("{WINDOWS_HEADER}\nwindow\t1\nsheet\n"), 2),
    ];
    for (text, line) in cases {
        let found = worksheet::read_windows_text(&text).err();
        assert!(
            matches!(found, Some(Error::Entry { line: found }) if found == line),
            "{text:?}"
        );
    }
    let windows = [
        "window\tfirst",
        "window\t-1",
        "window\t360\t616\trestored\t0",
        "window",
    ];
    for window in windows {
        let text = format!("{WINDOWS_HEADER}\n{window}\nsheet\n");
        let found = worksheet::read_windows_text(&text).err();
        assert!(
            matches!(found, Some(Error::Entry { line: 2 })),
            "{window:?}"
        );
    }
}

/// Verifies: REQ-FILE-11. Technique: boundary -- a worksheet one byte past
/// [`LARGEST_FILE`], made sparse. Oracle: specification -- refused as too
/// large by the one bounded read.
#[test]
fn a_worksheet_a_byte_past_the_largest_file_is_refused_as_too_large() {
    let directory = scratch();
    let windows = directory.path().join("windows");
    fs::File::create(&windows)
        .and_then(|file| file.set_len(LARGEST_FILE + 1))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let refused = worksheet::read_windows(&windows).err();
    assert!(
        matches!(&refused, Some(Error::TooLarge)),
        "a file past the bound"
    );
}

#[test]
fn a_file_that_cannot_be_read_or_written_is_reported() {
    let directory = scratch();
    let blocked = directory.path().join("blocked");
    fs::write(&blocked, "a file where a directory belongs")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let error = worksheet::write_windows(&blocked.join("windows"), &[]).err();
    assert!(matches!(&error, Some(Error::File { path, .. }) if path.ends_with("windows")));
    let said = error.map_or_else(String::new, |error| atomos_error::said(&error));
    assert!(said.starts_with("the worksheets' file: "), "{said}");
    let unreadable = worksheet::read_windows(directory.path()).err();
    assert!(
        matches!(unreadable, Some(Error::Irregular)),
        "a directory is no file"
    );
    let unreadable = worksheet::read_windows(&blocked.join("windows")).err();
    assert!(
        matches!(unreadable, Some(Error::File { .. })),
        "a file where a directory belongs"
    );
    let locked = directory.path().join("locked");
    fs::create_dir(&locked).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the directory this test just made, closed to provoke"
    )]
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o500))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let error = worksheet::write_windows(&locked.join("windows"), &[]).err();
    assert!(
        matches!(error, Some(Error::File { .. })),
        "a directory without write permission"
    );
    assert_eq!(
        fs::read_dir(&locked).map(Iterator::count).ok(),
        Some(0),
        "no temporary file is left behind"
    );
}

#[test]
fn a_file_beyond_the_bound_is_refused() {
    let directory = scratch();
    let path = directory.path().join("windows");
    let largest = usize::try_from(LARGEST_FILE).unwrap_or(usize::MAX);
    let entry = with_entries("function\tf\t10\tx\tx\t");
    let text = |description: usize| format!("{entry}{}\n", "d".repeat(description));
    let bound = largest - entry.len() - 1;
    fs::write(&path, text(bound)).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let read = worksheet::read_windows(&path);
    assert!(
        read.is_ok_and(|windows| windows[0].sheets[0].definitions[0].description.len() == bound),
        "a file of the bound is read"
    );
    fs::write(&path, text(bound + 1))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let error = worksheet::read_windows(&path).err();
    let said = error
        .as_ref()
        .map_or_else(String::new, |error| atomos_error::said(error));
    assert!(matches!(error, Some(Error::TooLarge)), "{said}");
    assert_eq!(said, "the worksheets' file is larger than 67108864 bytes");
    fs::write(&path, [0xff, 0xfe]).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let error = worksheet::read_windows(&path).err();
    assert!(matches!(error, Some(Error::File { .. })), "no UTF-8");
}

#[test]
fn the_text_of_a_worksheet_is_one_entry_a_line() {
    let sheet = Worksheet {
        definitions: vec![definition_of("g", &["a", "b"], "a\u{d7}b", "product", 8)],
        calculations: vec![decimal("2\u{d7}3", "6")],
        ..Worksheet::default()
    };
    assert_eq!(
        sheet.text(),
        "view\tbasic\nkeypad\tshown\nangle\tdegrees\nbase\t10\nword-size\t64\n\
         category\tangle\nsources\tdegree\ntargets\tradian\n\
         function\tg\t8\ta;b\ta\u{d7}b\tproduct\ncalculation\t2\u{d7}3\t6\tdecimal\texact\t\n"
    );
    let windows = one_window(Worksheet::default());
    assert!(
        worksheet::windows_text(&windows)
            .starts_with(&format!("{WINDOWS_HEADER}\nwindow\t0\nsheet\nview\t")),
    );
}

/// The answer of a calculation in a form: shown as the serialiser shows the
/// exact value `numerator / denominator` in that form, the value kept.
fn calculation_in(numerator: i64, denominator: i64, form: Form) -> Calculation {
    let value = Rational::fraction(numerator, denominator);
    let number = Number::of_rational(DEFAULT_PRECISION, value.clone());
    let shown = Serialiser::new(Format::Automatic, 10, 9)
        .show(&number, form, &mut Budget::new(Limits::interactive()))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    Calculation::new(
        format!("{numerator}\u{f7}{denominator}"),
        shown,
        Some(value),
    )
}

/// Verifies: Q-601 (a reopened worksheet shows what was shown).
/// Technique: partition, one calculation of each form and each marker, an
/// answer without an exact value among them. Oracle: the worksheet format's
/// documentation (the module's table): every field read back as written.
#[test]
fn every_form_and_marker_of_an_answer_survives_the_format() {
    let rounded = Shown {
        text: "3.141592654".to_owned(),
        form: Form::Decimal,
        approximate: true,
    };
    let calculations = vec![
        calculation_in(7, 4, Form::Decimal),
        calculation_in(-7, 4, Form::ImproperFraction),
        calculation_in(-7, 4, Form::MixedNumber),
        calculation_in(1, 3, Form::Decimal),
        Calculation::new("\u{3c0}", rounded, None),
        calculation_in(-1, 6, Form::RecurringDecimal),
        calculation_in(7, 4, Form::ContinuedFraction),
        Calculation::new(
            "cfrac(\u{3c0})",
            Shown {
                text: "[3; 7, 15, 1, 292, \u{2026}]".to_owned(),
                form: Form::ContinuedFraction,
                approximate: true,
            },
            None,
        ),
    ];
    let forms: Vec<(Form, bool)> = calculations
        .iter()
        .map(|calculation| (calculation.form, calculation.approximate))
        .collect();
    assert_eq!(
        forms,
        [
            (Form::Decimal, false),
            (Form::ImproperFraction, false),
            (Form::MixedNumber, false),
            (Form::Decimal, true),
            (Form::Decimal, true),
            (Form::RecurringDecimal, false),
            (Form::ContinuedFraction, false),
            (Form::ContinuedFraction, true),
        ]
    );
    let sheet = Worksheet {
        calculations,
        ..Worksheet::default()
    };
    let read = round_trip(sheet.clone());
    assert_eq!(read.calculations, sheet.calculations);
    assert!(sheet.text().contains(
        "calculation\t-7\u{f7}4\t\u{2212}1\u{2009}3\u{2044}4\tmixed-number\texact\t-7/4\n"
    ));
    assert!(
        sheet
            .text()
            .contains("calculation\t\u{3c0}\t3.141592654\tdecimal\tapproximate\t\n")
    );
    assert!(
        sheet.text().contains(
            "calculation\t-1\u{f7}6\t\u{2212}0.16\u{305}\trecurring-decimal\texact\t-1/6\n"
        )
    );
    assert!(
        sheet
            .text()
            .contains("calculation\t7\u{f7}4\t[1; 1, 3]\tcontinued-fraction\texact\t7/4\n")
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: Q-601. Technique: property, over every exact rational and
    /// every form. Oracle: the worksheet format's documentation -- writing
    /// and reading a worksheet gives the same exact value and the same form
    /// as were shown.
    #[test]
    fn every_form_of_an_exact_answer_survives_the_format(
        numerator in any::<i64>(),
        denominator in 1..i64::MAX,
        form in proptest::sample::select(Form::ALL.to_vec()),
    ) {
        let calculation = calculation_in(numerator, denominator, form);
        let sheet = Worksheet { calculations: vec![calculation.clone()], ..Worksheet::default() };
        let read = round_trip(sheet);
        prop_assert_eq!(&read.calculations, &vec![calculation]);
    }

    #[test]
    fn random_names_and_fractions_survive_the_format(
        name in "[\\PC&&\\S]{1,12}",
        numerator in any::<i64>(),
        denominator in 1..i64::MAX,
    ) {
        let mut variables = Variables::new();
        let value = Number::of_rational(128, Rational::fraction(numerator, denominator));
        variables.set(&name, value.clone());
        let read = round_trip(Worksheet { variables, ..Worksheet::default() });
        let found = read.variables.get(&name).cloned();
        prop_assert!(found.is_some_and(|found| same_number(&found, &value)));
    }

    #[test]
    fn random_fields_survive_the_format(
        description in "(?s).{0,40}",
        expression in "(?s).{0,40}",
        equation in "(?s).{0,40}",
        unit in "(?s).{0,12}",
    ) {
        let sheet = Worksheet {
            conversion: Conversion {
                category: unit.clone(),
                sources: vec![unit.clone()],
                targets: vec![unit],
            },
            definitions: vec![definition_of("f", &["x"], &expression, &description, 10)],
            calculations: vec![decimal(equation.clone(), equation)],
            ..Worksheet::default()
        };
        let read = round_trip(sheet.clone());
        prop_assert_eq!(&read.definitions, &sheet.definitions);
        prop_assert_eq!(&read.calculations, &sheet.calculations);
        prop_assert_eq!(&read.conversion, &sheet.conversion);
    }
}

#[test]
fn a_carriage_return_in_a_field_comes_back_as_written() {
    // Written as it was, a description ending in one lost it as the line
    // was read: a carriage return before the line feed was taken for part
    // of the line's end.
    for description in ["ends\r", "\r", "a\r\nb", "\r\r\r"] {
        let sheet = Worksheet {
            definitions: vec![definition_of("f", &["x"], "x\r", description, 10)],
            ..Worksheet::default()
        };
        let text = worksheet::windows_text(&one_window(sheet.clone()));
        assert!(!text.contains('\r'), "{text:?}");
        assert_eq!(only_sheet(&text).definitions, sheet.definitions);
    }
    // A carriage return written as it is, which no writer writes, is a
    // character of its field, never part of the line's end.
    let text = format!("{WINDOWS_HEADER}\r\n");
    assert!(worksheet::read_windows_text(&text).is_err(), "{text:?}");
}

#[test]
fn the_most_precision_a_number_takes_is_the_most_a_variable_claims() {
    let read = only_sheet(&with_entries("variable\tx\texact\t65536\t1/3\n"));
    assert_eq!(read.variables.get("x").map(Number::precision), Some(65536));
}

/// Verifies: a file of kept windows not read yet is never written over.
/// Technique: state transition -- unread, read, taken again. Oracle:
/// specification -- nothing is taken to write before the read; after it,
/// the windows taken are the ones known.
#[test]
fn windows_not_read_yet_are_never_taken_to_write() {
    let mut known = Known::default();
    assert!(known.windows().is_none());
    assert!(known.take(one_window(Worksheet::default())).is_none());
    assert!(known.windows().is_none(), "an unread file took windows");
    let mut read = Known::Taken(Vec::new());
    assert_eq!(read.windows().map(<[KeptWindow]>::len), Some(0));
    let taken = read.take(one_window(Worksheet::default()));
    assert_eq!(taken.map(|windows| windows.len()), Some(1));
    assert_eq!(read.windows().map(<[KeptWindow]>::len), Some(1));
    assert!(matches!(known, Known::Unread));
}
