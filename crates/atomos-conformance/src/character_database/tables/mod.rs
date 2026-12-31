// SPDX-License-Identifier: Apache-2.0

//! §6b, the tables of other crates the same database makes: atomos-matching's
//! full case folding and default-ignorable code points ([`folding`]), what
//! Python's `str` and `re` say of a character ([`python`]) and its
//! titlecase ([`titlecase`]), which atomos-jinja answers as Jinja2 does,
//! and which characters make words for the Text Editor's statistics
//! ([`words`]). Each is made by its generator from the files of
//! [`DIRECTORY`] it names, under its crate's licence ([`super::licence`]),
//! and held to them byte for byte by C-UNICODE-1 as the width table is;
//! `cargo xtask format` writes each. A table carries the mark `@generated` in
//! its first five lines and the version of Unicode it is of, and
//! `ci/generated.tsv` names it (C-GENERATED-1, CONTRIBUTING.md §5d rule
//! 7): no table of Unicode is made by a program run by hand (roadmap
//! M0.173).

pub mod folding;
pub mod python;
pub mod titlecase;
pub mod words;

use std::fmt::Write as _;

use super::{CODE_POINTS, DIRECTORY, Database, Entry, Error, missing, read};

/// A table of another crate the database makes.
#[derive(Debug, Clone, Copy)]
pub struct Table {
    /// Where it is, from the repository's root.
    pub path: &'static str,
    /// The manifest of the crate that holds it, which says the licence its
    /// header carries.
    pub manifest: &'static str,
    /// The files of the database it is made from, by their names in
    /// [`DIRECTORY`], in the order its generator takes their texts.
    pub files: &'static [&'static str],
    /// Its generator: the files' texts, in their order, and the licence its
    /// header says, its crate's.
    pub generated: fn(&[&str], &str) -> Result<String, Error>,
}

/// Every table of another crate the database makes.
pub const TABLES: [Table; 4] = [
    folding::TABLE,
    python::TABLE,
    titlecase::TABLE,
    words::TABLE,
];

impl Table {
    /// Whether a tree holds the table: where it holds the table or a file
    /// of the database only it is made from -- `exists` telling of a path
    /// from the repository's root whether the tree holds a file there.
    pub fn held(&self, exists: impl Fn(&str) -> bool) -> bool {
        exists(self.path)
            || self
                .files
                .iter()
                .any(|file| alone(file) && exists(&format!("{DIRECTORY}{file}")))
    }
}

/// Whether `file` is read by one table alone of every table the database
/// makes.
fn alone(file: &str) -> bool {
    let readers = TABLES
        .iter()
        .filter(|table| table.files.contains(&file))
        .count();
    readers == 1 && !super::FILES.contains(&file) && !super::properties::FILES.contains(&file)
}

/// The texts `texts` as the `N` a generator takes.
///
/// # Errors
///
/// [`Error::Files`]: another number of texts.
fn exactly<'a, const N: usize>(texts: &[&'a str]) -> Result<[&'a str; N], Error> {
    <[&str; N]>::try_from(texts).map_err(|_| Error::Files {
        expected: N,
        given: texts.len(),
    })
}

/// The file `file`'s `text` read: its version and lines, and its defaults
/// (`# @missing:` lines), each refused as the file's.
///
/// # Errors
///
/// [`Error::Unread`]: a line or a default that is no range and value, or a
/// header that names no version.
fn database<'a>(
    file: &'static str,
    text: &'a str,
) -> Result<(Database<'a>, Vec<Entry<'a>>), Error> {
    let unread = |why| Error::Unread {
        file,
        why: Box::new(why),
    };
    Ok((read(text).map_err(unread)?, missing(text).map_err(unread)?))
}

/// The General Category of every code point, by its short name, from
/// `DerivedGeneralCategory.txt`'s `database` and `defaults`: the defaults
/// first, in their order, then the lines (UAX #44, section 4.2.10).
///
/// # Errors
///
/// [`Error::Unaliased`]: a value that is no category's short name -- a
/// capital and a small letter --, which the tables are written of;
/// [`Error::Uncovered`]: a code point neither a line nor a default names.
fn categories<'a>(database: &Database<'a>, defaults: &[Entry<'a>]) -> Result<Vec<&'a str>, Error> {
    // A value is never empty (`read`, `missing`): empty is a code point
    // no line gives one.
    let mut values = vec![""; CODE_POINTS];
    for entry in defaults.iter().chain(&database.entries) {
        let short = matches!(entry.value.as_bytes(), [first, second]
            if first.is_ascii_uppercase() && second.is_ascii_lowercase());
        if !short {
            return Err(Error::Unaliased {
                file: CATEGORIES,
                property: "gc",
                value: entry.value.to_owned(),
            });
        }
        values[entry.span()].fill(entry.value);
    }
    match values.iter().position(|value| value.is_empty()) {
        Some(code) => Err(Error::Uncovered {
            file: CATEGORIES,
            code,
        }),
        None => Ok(values),
    }
}

/// The file of the General Category.
const CATEGORIES: &str = "DerivedGeneralCategory.txt";

/// A code point as a Rust literal of a `u32`, of five hexadecimal digits
/// at least, the last four set apart where there are six -- as Clippy
/// reads a long literal.
fn literal(code: usize) -> String {
    let digits = format!("{code:05X}");
    match digits.len() {
        6 => format!("0x{}_{}", &digits[..2], &digits[2..]),
        _ => format!("0x{digits}"),
    }
}

/// Where `holds` starts and stops holding over every code point -- from
/// nothing before U+0000 to nothing past U+10FFFF -- written as the lines of
/// a Rust array of `u32`, ten a line.
fn boundaries(holds: &[bool]) -> String {
    let mut codes = Vec::new();
    let mut before = false;
    for (code, &now) in holds.iter().chain([&false]).enumerate() {
        if now != before {
            codes.push(literal(code));
            before = now;
        }
    }
    let mut out = String::new();
    for line in codes.chunks(10) {
        let _ = writeln!(out, "    {},", line.join(", "));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{TABLES, Table, alone, boundaries, categories, database, exactly, literal};
    use crate::character_database::{DIRECTORY, Error};

    /// Verifies: REQ-TEXT-1. Technique: partition (a file one table reads,
    /// one two read, one the width table reads; the table there, a file
    /// only it reads there, neither). Oracle: specification (a table is
    /// held where the tree holds it or a file only it is made from).
    #[test]
    fn a_table_is_held_where_the_tree_holds_it_or_a_file_only_it_reads() {
        assert!(alone("CaseFolding.txt"), "only the folding reads it");
        assert!(
            !alone("DerivedBidiClass.txt"),
            "the properties' table reads it too"
        );
        assert!(
            !alone("DerivedGeneralCategory.txt"),
            "the width table reads it too"
        );
        let [folding, python, _, _] = TABLES;
        let only = |path: &str| path == format!("{DIRECTORY}CaseFolding.txt");
        assert!(folding.held(only) && !python.held(only));
        assert!(python.held(|path| path == python.path));
        let shared = |path: &str| path == format!("{DIRECTORY}DerivedGeneralCategory.txt");
        assert!(!TABLES.iter().any(|table| table.held(shared)));
    }

    /// Verifies: REQ-TEXT-1. Technique: boundary (as many texts as files,
    /// one fewer). Oracle: specification (a generator takes the texts of
    /// its files, and refuses another number).
    #[test]
    fn a_generator_takes_as_many_texts_as_its_files() {
        assert_eq!(exactly::<2>(&["a", "b"]), Ok(["a", "b"]));
        assert_eq!(
            exactly::<2>(&["a"]),
            Err(Error::Files {
                expected: 2,
                given: 1
            })
        );
        for Table {
            files, generated, ..
        } in TABLES
        {
            let texts = vec![""; files.len() + 1];
            assert_eq!(
                generated(&texts, "Apache-2.0"),
                Err(Error::Files {
                    expected: files.len(),
                    given: files.len() + 1
                })
            );
        }
    }

    /// Verifies: REQ-TEXT-1. Technique: boundary (four digits, five, six).
    /// Oracle: specification (five digits at least, six apart by an
    /// underscore before the last four).
    #[test]
    fn a_code_point_is_written_as_clippy_reads_a_long_literal() {
        assert_eq!(literal(0x41), "0x00041");
        assert_eq!(literal(0x1_F600), "0x1F600");
        assert_eq!(literal(0x10_FFFF), "0x10_FFFF");
        assert_eq!(literal(0x11_0000), "0x11_0000");
    }

    /// Verifies: REQ-TEXT-1. Technique: boundary (a run from U+0000, one to
    /// the last code point, eleven boundaries over two lines). Oracle:
    /// specification (where the property starts and stops holding, ten a
    /// line, the end past U+10FFFF).
    #[test]
    fn boundaries_are_where_a_property_starts_and_stops_holding() {
        let mut holds = vec![false; 0x11_0000];
        holds[0] = true;
        assert_eq!(boundaries(&holds), "    0x00000, 0x00001,\n");
        holds[0x10_FFFF] = true;
        assert_eq!(
            boundaries(&holds),
            "    0x00000, 0x00001, 0x10_FFFF, 0x11_0000,\n"
        );
        let mut many = vec![false; 0x11_0000];
        for code in [2, 4, 6, 8, 10, 12] {
            many[code] = true;
        }
        assert_eq!(
            boundaries(&many),
            "    0x00002, 0x00003, 0x00004, 0x00005, 0x00006, 0x00007, 0x00008, 0x00009, \
             0x0000A, 0x0000B,\n    0x0000C, 0x0000D,\n"
        );
    }

    /// Verifies: REQ-TEXT-1. Technique: partition (a code point a default
    /// names, one a line names over it, one neither names, a default by
    /// its long name). Oracle: specification (UAX #44 4.2.10: defaults
    /// first, then lines; the table is total, of short names).
    #[test]
    fn every_code_point_takes_its_category_from_its_line_or_its_default() {
        let text = "# DerivedGeneralCategory-18.0.0.txt\n# @missing: 0000..10FFFF; Cn\n\
                    0041 ; Lu\n";
        let (read, defaults) = database("DerivedGeneralCategory.txt", text).expect("it reads");
        let all = categories(&read, &defaults).expect("every code point");
        assert_eq!((all[0x40], all[0x41], all[0x10_FFFF]), ("Cn", "Lu", "Cn"));
        let (read, _) = database("DerivedGeneralCategory.txt", text).expect("it reads");
        assert_eq!(
            categories(&read, &[]),
            Err(Error::Uncovered {
                file: "DerivedGeneralCategory.txt",
                code: 0
            })
        );
        let long = "# DerivedGeneralCategory-18.0.0.txt\n# @missing: 0000..10FFFF; Unassigned\n";
        let (read, defaults) = database("DerivedGeneralCategory.txt", long).expect("it reads");
        assert_eq!(
            categories(&read, &defaults),
            Err(Error::Unaliased {
                file: "DerivedGeneralCategory.txt",
                property: "gc",
                value: "Unassigned".to_owned()
            })
        );
        assert!(matches!(
            database("CaseFolding.txt", "no header\n"),
            Err(Error::Unread {
                file: "CaseFolding.txt",
                ..
            })
        ));
    }
}
