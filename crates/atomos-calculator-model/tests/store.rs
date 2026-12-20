// SPDX-License-Identifier: GPL-3.0-or-later

//! The files of the person's variables and functions: written and read
//! back exactly, complex values and long fractions included, an `=` or `@`
//! in a description kept, a damaged file refused, a write atomic and its
//! directory private (the porting specification, 7.2, 7.3 and 13 #25).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use atomos_calculator_model::functions::user::Definition;
use atomos_calculator_model::number::Number;
use atomos_calculator_model::store::{self, Error, FUNCTIONS_HEADER, VARIABLES_HEADER};
use atomos_calculator_model::variables::Variables;
use atomos_multiprecision::{Complex, Float, Integer, Rational};
use proptest::prelude::*;
use tempfile::TempDir;

/// A directory of the test's own under the target directory.
fn scratch() -> TempDir {
    tempfile::Builder::new()
        .prefix("store-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)))
}

/// A file in a directory that does not yet exist.
fn nested_file(directory: &Path, name: &str) -> PathBuf {
    directory.join("calculator").join(name)
}

/// Whether two numbers are equal in value, precision and exactness.
fn same_number(left: &Number, right: &Number) -> bool {
    left.equals(right) && left.precision() == right.precision() && left.exact() == right.exact()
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

#[test]
fn variables_are_read_back_exactly_as_written() {
    let directory = scratch();
    let path = nested_file(directory.path(), "variables");
    let mut variables = Variables::new();
    let third = Rational::fraction(Integer::from(1), Integer::from(3));
    variables.set("third", Number::of_rational(2000, third));
    let pi = Float::pi(300);
    variables.set(
        "z",
        Number::of_complex(Complex::with_rounded_parts(300, &pi, &Float::from(-2.5))),
    );
    variables.set("tab\tand\\new\nline", Number::integer(64, -7));
    store::write_variables(&path, &variables)
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let read = store::read_variables(&path)
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let pairs: Vec<(&str, &Number)> = read.iter().collect();
    assert_eq!(pairs.len(), 3);
    for (name, value) in variables.iter() {
        let found = read
            .get(name)
            .unwrap_or_else(|| panic!("{name:?} is read back"));
        assert!(same_number(found, value), "{name:?}");
    }
    let mode = fs::metadata(path.parent().unwrap_or(&path)).map_or_else(
        |error| panic!("{}", atomos_journal::said(&error)),
        |metadata| metadata.permissions().mode() & 0o777,
    );
    assert_eq!(mode, 0o700, "the directory is its owner's alone");
}

#[test]
fn functions_are_read_back_with_their_descriptions_intact() {
    let directory = scratch();
    let path = nested_file(directory.path(), "functions");
    let definitions = vec![
        definition_of("add", &["x", "y"], "x+y", "a = b @ c", 10),
        definition_of("seven", &[], "7", "", 16),
        definition_of("lines", &["t"], "t\u{d7}2", "one\ttwo\nthree\\", 2),
    ];
    store::write_functions(&path, &definitions)
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let read = store::read_functions(&path)
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert_eq!(read, definitions);
}

#[test]
fn a_missing_file_holds_nothing() {
    let directory = scratch();
    let variables = store::read_variables(&directory.path().join("none"));
    assert!(variables.is_ok_and(|variables| variables.iter().next().is_none()));
    let functions = store::read_functions(&directory.path().join("none"));
    assert!(functions.is_ok_and(|functions| functions.is_empty()));
}

#[test]
fn a_file_of_another_format_is_refused() {
    let found = store::read_variables_text("x=1.5\n").err();
    assert!(matches!(
        found,
        Some(Error::Header {
            expected: VARIABLES_HEADER,
            ..
        })
    ));
    let found = store::read_functions_text("").err();
    assert!(matches!(
        found,
        Some(Error::Header {
            expected: FUNCTIONS_HEADER,
            ..
        })
    ));
}

#[test]
fn damaged_variable_entries_are_refused_by_their_line() {
    let damaged = [
        "x\texact\t64\tone/third",
        "x\texact\t0\t1/3",
        "x\texact\t65537\t1/3",
        "x\tfloat\t2000\t@Inf@\t0",
        "x\tfloat\t2000\t0\t-@Inf@",
        "x\tfloat\t64\t@NaN@\t0",
        "x\texact\tmany\t1/3",
        "x\tfloat\t64\tzz\t0",
        "x\tfloat\t64\t0",
        "x\tother\t64\t1",
        "x\\q\texact\t64\t1",
        "x\\",
    ];
    for entry in damaged {
        let text = format!("{VARIABLES_HEADER}\ny\texact\t64\t1\n{entry}\n");
        let found = store::read_variables_text(&text).err();
        assert!(matches!(found, Some(Error::Entry { line: 3 })), "{entry:?}");
    }
}

#[test]
fn damaged_function_entries_are_refused_by_their_line() {
    let damaged = [
        "f\t10\tx\tx",
        "f\tten\tx\tx\t",
        "f\t17\tx\tx\t",
        "f\t1\tx\tx\t",
    ];
    for entry in damaged {
        let text = format!("{FUNCTIONS_HEADER}\n{entry}\n");
        let found = store::read_functions_text(&text).err();
        assert!(matches!(found, Some(Error::Entry { line: 2 })), "{entry:?}");
    }
}

#[test]
fn a_file_that_cannot_be_read_or_written_is_reported() {
    let directory = scratch();
    let blocked = directory.path().join("blocked");
    fs::write(&blocked, "a file where a directory belongs")
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let error = store::write_variables(&blocked.join("variables"), &Variables::new()).err();
    assert!(matches!(&error, Some(Error::File { path, .. }) if path.ends_with("variables")));
    let said = error.map_or_else(String::new, |error| atomos_journal::said(&error));
    assert!(said.contains("blocked"), "{said}");
    let unreadable = store::read_functions(directory.path()).err();
    assert!(
        matches!(unreadable, Some(Error::Irregular { .. })),
        "a directory is no file"
    );
    let unreadable = store::read_variables(&blocked.join("variables")).err();
    assert!(
        matches!(unreadable, Some(Error::File { .. })),
        "a file where a directory belongs"
    );
    let locked = directory.path().join("locked");
    fs::create_dir(&locked).unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o500))
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let error = store::write_functions(&locked.join("functions"), &[]).err();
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
    let path = directory.path().join("functions");
    let largest = usize::try_from(store::LARGEST_FILE).unwrap_or(usize::MAX);
    let entry = format!("{FUNCTIONS_HEADER}\nf\t10\tx\tx\t");
    let text = |description: usize| format!("{entry}{}\n", "d".repeat(description));
    let bound = largest - entry.len() - 1;
    fs::write(&path, text(bound))
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let read = store::read_functions(&path);
    assert!(
        read.is_ok_and(|definitions| definitions[0].description.len() == bound),
        "a file of the bound is read"
    );
    fs::write(&path, text(bound + 1))
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let error = store::read_functions(&path).err();
    let said = error
        .as_ref()
        .map_or_else(String::new, |error| atomos_journal::said(error));
    assert!(matches!(error, Some(Error::TooLarge { .. })), "{said}");
    assert!(said.contains("1048576 bytes"), "{said}");
    fs::write(&path, [0xff, 0xfe])
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let error = store::read_functions(&path).err();
    assert!(matches!(error, Some(Error::File { .. })), "no UTF-8");
}

#[test]
fn a_write_replaces_the_file_whole() {
    let directory = scratch();
    let path = directory.path().join("functions");
    let first = [definition_of("f", &["x"], "x", "", 10)];
    store::write_functions(&path, &first)
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    store::write_functions(&path, &[])
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert_eq!(text, format!("{FUNCTIONS_HEADER}\n"));
    let entries = fs::read_dir(directory.path()).map(Iterator::count).ok();
    assert_eq!(entries, Some(1), "only the file itself");
}

#[test]
fn the_text_of_a_store_is_its_header_and_its_entries() {
    let text = store::functions_text(&[definition_of("g", &["a", "b"], "a\u{d7}b", "product", 8)]);
    assert_eq!(
        text,
        format!("{FUNCTIONS_HEADER}\ng\t8\ta;b\ta\u{d7}b\tproduct\n")
    );
    let text = store::variables_text(&Variables::new());
    assert_eq!(text, format!("{VARIABLES_HEADER}\n"));
}

proptest! {
    #[test]
    fn random_names_and_fractions_survive_the_file_format(
        name in "\\PC{1,12}",
        numerator in any::<i64>(),
        denominator in 1..i64::MAX,
    ) {
        let mut variables = Variables::new();
        let value = Number::of_rational(128, Rational::fraction(numerator, denominator));
        variables.set(&name, value.clone());
        let read = store::read_variables_text(&store::variables_text(&variables));
        let found = read.ok().and_then(|read| read.get(&name).cloned());
        prop_assert!(found.is_some_and(|found| same_number(&found, &value)));
    }

    #[test]
    fn random_descriptions_survive_the_file_format(description in "(?s).{0,40}", expression in "(?s).{0,40}") {
        let definitions = [definition_of("f", &["x"], &expression, &description, 10)];
        let read = store::read_functions_text(&store::functions_text(&definitions));
        prop_assert_eq!(read.ok(), Some(definitions.to_vec()));
    }
}

#[test]
fn a_carriage_return_in_a_field_comes_back_as_written() {
    // Written as it was, a description ending in one lost it as the line
    // was read: a carriage return before the line feed was taken for part
    // of the line's end.
    for description in ["ends\r", "\r", "a\r\nb", "\r\r\r"] {
        let definitions = [definition_of("f", &["x"], "x\r", description, 10)];
        let text = store::functions_text(&definitions);
        assert!(!text.contains('\r'), "{text:?}");
        let read = store::read_functions_text(&text)
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        assert_eq!(read, definitions.to_vec());
    }
    // A carriage return written as it is, which no writer writes, is a
    // character of its field, never part of the line's end.
    let text = format!("{FUNCTIONS_HEADER}\r\n");
    assert!(store::read_functions_text(&text).is_err(), "{text:?}");
}

#[test]
fn the_settings_most_precision_is_the_most_a_stored_value_claims() {
    let text = format!("{VARIABLES_HEADER}\nx\texact\t65536\t1/3\n");
    let variables = store::read_variables_text(&text)
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert_eq!(
        variables
            .get("x")
            .map(atomos_calculator_model::number::Number::precision),
        Some(65536)
    );
}
