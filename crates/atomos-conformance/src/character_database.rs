// SPDX-License-Identifier: Apache-2.0

//! §6b, the columns a terminal draws a character in: `atomos-terminal-text`'s
//! table, generated from the Unicode Character Database's files that crate
//! holds and held to them byte for byte (archreview R26-9, REQ-OUT-4).
//!
//! The files are Unicode's as it publishes them, each named in
//! [`FILES`]; [`read`] reads one -- its version, from its header, and each
//! line's range of code points with the value of its property -- and
//! [`generated_under`] makes the table of them by the rules
//! `atomos-terminal-text` documents for its columns, which are glibc's
//! `wcwidth(3)`'s:
//!
//! - **none** for a control (General Category `Cc`); for a mark (`Mn`,
//!   `Me`); for a format character (`Cf`) that is default ignorable
//!   (`Default_Ignorable_Code_Point`), but the soft hyphen, which is drawn
//!   -- a format character that is not, a prepended concatenation mark or an
//!   interlinear annotation, is drawn too; and for a Hangul vowel or final
//!   consonant (Hangul Syllable Type `V`, `T`);
//! - **two** for East Asian Width `W` and `F`, and for emoji presentation
//!   (`Emoji_Presentation`);
//! - **one** for everything else.
//!
//! Beside it, the emoji of text presentation -- `Emoji`, one column -- that
//! VARIATION SELECTOR-16 widens. `cargo xtask fix` writes the table;
//! the rule fails a table that is not what the files make, and files that
//! do not read.

use std::fmt::Write as _;

use crate::{Case, Class, Finding, Reach, Rule, Set, Tree};

/// The paragraph.
const ID: &str = "C-UNICODE-1";

/// Where the files are, from the repository's root.
pub const DIRECTORY: &str = "crates/atomos-terminal-text/data/character-database/";

/// The table generated from them, from the repository's root.
pub const TABLE: &str = "crates/atomos-terminal-text/src/columns/table.rs";

/// The manifest of the table's crate, `atomos-terminal-text`, which says
/// the licence its table carries ([`licence`]).
pub const MANIFEST: &str = "crates/atomos-terminal-text/Cargo.toml";

/// What a Rust file's first line says before its licence (C-LICENCE-2).
const NOTICE: &str = "// SPDX-License-Identifier: ";

/// The files of the database the table is made from, by their names in
/// [`DIRECTORY`], in the order [`generated_under`] takes their texts.
pub const FILES: [&str; 5] = [
    "DerivedGeneralCategory.txt",
    "EastAsianWidth.txt",
    "emoji-data.txt",
    "HangulSyllableType.txt",
    "DerivedCoreProperties.txt",
];

/// The files the tree holds otherwise than Unicode publishes them:
/// `emoji-data.txt`, whose comments after its lines' data show each emoji
/// itself, with the joiners and variation selectors §1 keeps out of every
/// text of the tree. Each other file is held byte for byte as published.
pub const STRIPPED: [&str; 1] = ["emoji-data.txt"];

/// The highest code point.
const LAST: u32 = 0x10_ffff;

/// How many code points there are.
const CODE_POINTS: usize = 0x11_0000;

/// SOFT HYPHEN: a default ignorable format character a terminal draws as a
/// hyphen.
const SOFT_HYPHEN: usize = 0xad;

/// A file of the database read ([`read`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Database<'a> {
    /// The version of Unicode its header names: `18.0.0`, or `18.0` where
    /// it names no update, as emoji's data does.
    pub version: &'a str,
    /// Its lines, in order.
    pub entries: Vec<Entry<'a>>,
}

/// A line of a file: a range of code points and the value its property
/// gives them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry<'a> {
    /// The first code point.
    pub first: u32,
    /// The last, the first where the line names one.
    pub last: u32,
    /// The value, the line's second field: `W`, `Mn`, `Emoji`.
    pub value: &'a str,
}

impl Entry<'_> {
    /// The line's code points, as indices of a table of them all: [`read`]
    /// keeps every range within U+10FFFF.
    fn span(&self) -> std::ops::RangeInclusive<usize> {
        let index = |code: u32| usize::try_from(code).unwrap_or(CODE_POINTS - 1);
        index(self.first)..=index(self.last)
    }
}

/// Why a file of the database does not read, or the files make no table.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A line is not a range of code points, a `;` and a value.
    #[error("line {line} is not a range of code points, a semicolon and a value")]
    Malformed {
        /// The line, from one.
        line: usize,
    },
    /// A line's range runs backwards or past the last code point.
    #[error("line {line} names a range that runs backwards or past U+10FFFF")]
    Range {
        /// The line, from one.
        line: usize,
    },
    /// The header names no version of Unicode.
    #[error(
        "its header names no version: neither a first line `# <name>-<version>.txt` nor a line \
         `# Version: <version>`"
    )]
    Unversioned,
    /// A file is not text.
    #[error("{file} is not UTF-8")]
    Unreadable {
        /// The file's name.
        file: &'static str,
    },
    /// A file does not read.
    #[error("{file}: {why}")]
    Unread {
        /// The file's name.
        file: &'static str,
        /// Why.
        why: Box<Error>,
    },
    /// The files are of different versions of Unicode.
    #[error("{file} is of Unicode {version}, and {first} of {expected}")]
    Versions {
        /// The file whose version differs.
        file: &'static str,
        /// Its version.
        version: String,
        /// The first file.
        first: &'static str,
        /// The first file's version.
        expected: String,
    },
    /// No manifest of the tree says the table's licence, and no table there
    /// names one in its header.
    #[error(
        "no manifest says the licence of the table's crate, and the table names none in its \
         first line: the table carries its crate's licence (C-LICENCE-2)"
    )]
    Unlicensed,
}

/// A file of the database read: its version, from its header, and its
/// lines, each `<first>[..<last>] ; <value> [; ...] [# comment]`, comments
/// and blank lines aside.
///
/// # Errors
///
/// A line that is no range, a semicolon and a value, a range that runs
/// backwards or past U+10FFFF, and a header that names no version.
pub fn read(text: &str) -> Result<Database<'_>, Error> {
    let version = version(text).ok_or(Error::Unversioned)?;
    let mut entries = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        let data = line.split_once('#').map_or(line, |(data, _)| data).trim();
        if data.is_empty() {
            continue;
        }
        let mut fields = data.split(';').map(str::trim);
        let range = fields.next().unwrap_or_default();
        let value = fields
            .next()
            .filter(|value| !value.is_empty())
            .ok_or(Error::Malformed { line: number })?;
        let (first, last) = range.split_once("..").unwrap_or((range, range));
        let (first, last) = (code_point(first), code_point(last));
        let (Some(first), Some(last)) = (first, last) else {
            return Err(Error::Malformed { line: number });
        };
        if first > last || last > LAST {
            return Err(Error::Range { line: number });
        }
        entries.push(Entry { first, last, value });
    }
    Ok(Database { version, entries })
}

/// The file `file` as the tree holds it, made from `published`, its text as
/// Unicode publishes it: as it is, but for a file of [`STRIPPED`], each of
/// whose lines that holds data loses its comment and the white space before
/// it -- a line of comment alone, and an empty one, kept. Deterministic, so
/// that the file held is the published one's by its digest
/// (`cargo xtask unicode`), and what the table is made of, the data, is
/// Unicode's unchanged.
#[must_use]
pub fn held(file: &str, published: &str) -> String {
    if !STRIPPED.contains(&file) {
        return published.to_owned();
    }
    let mut held = String::with_capacity(published.len());
    for line in published.split_inclusive('\n') {
        let (body, end) = line
            .strip_suffix('\n')
            .map_or((line, ""), |body| (body, "\n"));
        if body.is_empty() || body.starts_with('#') {
            held.push_str(line);
            continue;
        }
        held.push_str(
            body.split_once('#')
                .map_or(body, |(data, _)| data)
                .trim_end(),
        );
        held.push_str(end);
    }
    held
}

/// A code point as the database writes it: four to six hexadecimal digits.
fn code_point(text: &str) -> Option<u32> {
    if !(4..=6).contains(&text.len()) || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(text, 16).ok()
}

/// The version a file's header names: its first line's `# <name>-<version>.txt`,
/// or a line `# Version: <version>` among the comments it begins with. A
/// version is numbers apart by full stops.
fn version(text: &str) -> Option<&str> {
    let numbers = |version: &&str| {
        version
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
    };
    let named = text
        .lines()
        .next()?
        .strip_prefix("# ")
        .and_then(|first| first.strip_suffix(".txt"))
        .and_then(|name| name.rsplit_once('-'))
        .map(|(_, version)| version)
        .filter(numbers);
    named.or_else(|| {
        text.lines()
            .take_while(|line| line.starts_with('#'))
            .find_map(|line| line.strip_prefix("# Version: "))
            .map(str::trim)
            .filter(numbers)
    })
}

/// The licence the table carries in `tree`, as C-LICENCE-2 holds its
/// header: its crate's, as the manifests publish it, the workspace's where
/// no member holds the table; where the tree has no workspace manifest to
/// say either -- and C-LICENCE-2 judges none of its files --, the one the
/// table's own header names.
///
/// # Errors
///
/// [`Error::Unlicensed`]: no manifest says it, and the tree holds no table
/// whose header names one.
pub fn licence(tree: &Tree) -> Result<String, Error> {
    let workspace = crate::workspace::read(tree);
    let published = workspace
        .holding(TABLE)
        .and_then(|member| workspace.licence(member))
        .or_else(|| workspace.general_licence());
    if let Some(licence) = published {
        return Ok(licence.to_owned());
    }
    tree.file(TABLE)
        .and_then(|table| std::str::from_utf8(table).ok())
        .and_then(|table| table.lines().next())
        .and_then(|line| line.strip_prefix(NOTICE))
        .map(str::trim)
        .filter(|licence| !licence.is_empty())
        .map(str::to_owned)
        .ok_or(Error::Unlicensed)
}

/// The table, as `atomos-terminal-text` holds it in [`TABLE`], made from
/// the files' texts in the order of [`FILES`], its header saying
/// `licence`, the licence of the tree it is made for ([`licence`]).
///
/// # Errors
///
/// A file that does not read ([`read`]), and files of different versions of
/// Unicode -- a version without an update, `18.0`, agreeing with each of
/// its updates.
pub fn generated_under(texts: [&str; 5], licence: &str) -> Result<String, Error> {
    let [categories, east_asian, emoji, hangul, core] = texts;
    let read_file = |at: usize, text| {
        read(text).map_err(|why| Error::Unread {
            file: FILES[at],
            why: Box::new(why),
        })
    };
    let databases = [
        read_file(0, categories)?,
        read_file(1, east_asian)?,
        read_file(2, emoji)?,
        read_file(3, hangul)?,
        read_file(4, core)?,
    ];
    let version = databases[0].version;
    for (file, database) in FILES.into_iter().zip(&databases) {
        let agrees = database.version == version
            || version
                .strip_prefix(database.version)
                .is_some_and(|update| update.starts_with('.'));
        if !agrees {
            return Err(Error::Versions {
                file,
                version: database.version.to_owned(),
                first: FILES[0],
                expected: version.to_owned(),
            });
        }
    }
    let [categories, east_asian, emoji, hangul, core] = &databases;
    let mut columns = vec![1_u8; CODE_POINTS];
    let mut ignorable = vec![false; CODE_POINTS];
    let mut format = vec![false; CODE_POINTS];
    let mut text_emoji = vec![false; CODE_POINTS];
    // Each line's range marked at once, however wide: a line of the whole
    // code space costs one fill, not a step for each code point.
    let mark = |database: &Database<'_>, values: &[&str], marks: &mut [u8], to: u8| {
        for entry in database
            .entries
            .iter()
            .filter(|entry| values.contains(&entry.value))
        {
            marks[entry.span()].fill(to);
        }
    };
    let flag = |database: &Database<'_>, values: &[&str], flags: &mut [bool]| {
        for entry in database
            .entries
            .iter()
            .filter(|entry| values.contains(&entry.value))
        {
            flags[entry.span()].fill(true);
        }
    };
    mark(east_asian, &["W", "F"], &mut columns, 2);
    mark(emoji, &["Emoji_Presentation"], &mut columns, 2);
    mark(categories, &["Mn", "Me", "Cc"], &mut columns, 0);
    mark(hangul, &["V", "T"], &mut columns, 0);
    flag(core, &["Default_Ignorable_Code_Point"], &mut ignorable);
    ignorable[SOFT_HYPHEN] = false;
    flag(categories, &["Cf"], &mut format);
    flag(emoji, &["Emoji"], &mut text_emoji);
    // A format character takes none where it is default ignorable; an emoji
    // is of text presentation where it takes one.
    for (code, columns) in columns.iter_mut().enumerate() {
        if format[code] && ignorable[code] {
            *columns = 0;
        }
        text_emoji[code] &= *columns == 1;
    }
    Ok(written(version, &columns, &text_emoji, licence))
}

/// Every run of consecutive code points `keep` takes, with the value it
/// says, as the first and last of each run and the value.
fn runs<T: Copy + PartialEq>(values: &[T], keep: impl Fn(T) -> bool) -> Vec<(usize, usize, T)> {
    let mut runs: Vec<(usize, usize, T)> = Vec::new();
    for (code, &value) in values.iter().enumerate() {
        if !keep(value) {
            continue;
        }
        match runs.last_mut() {
            Some((_, last, held)) if *last + 1 == code && *held == value => *last = code,
            _ => runs.push((code, code, value)),
        }
    }
    runs
}

/// The table's text, its header saying `licence`, its crate's; the
/// database's data in it is Unicode-3.0, as the crate's `ATTRIBUTION.md`
/// says.
fn written(version: &str, columns: &[u8], text_emoji: &[bool], licence: &str) -> String {
    let ranges = runs(columns, |columns| columns != 1);
    let emoji = runs(text_emoji, |emoji| emoji);
    let mut out = String::new();
    let _ = write!(
        out,
        "{NOTICE}{licence}\n\n\
         //! The columns of every character that takes none or two, made from\n\
         //! the Unicode Character Database {version}'s files in\n\
         //! `data/character-database/` by `cargo xtask fix`\n\
         //! (`atomos_conformance::character_database`), which the lint stage\n\
         //! holds it to byte for byte: never edited by hand.\n\n\
         /// The version of the Unicode Character Database the table is made\n\
         /// from.\n\
         pub(super) const VERSION: &str = \"{version}\";\n\n\
         /// Every range of characters that takes no column or two, in order\n\
         /// and apart: its first, its last and its columns. Every other\n\
         /// character takes one.\n\
         pub(super) static RANGES: [(char, char, u8); {}] = [\n",
        ranges.len()
    );
    for (first, last, columns) in &ranges {
        let _ = writeln!(
            out,
            "    ('\\u{{{first:x}}}', '\\u{{{last:x}}}', {columns}),"
        );
    }
    let _ = write!(
        out,
        "];\n\n\
         /// Every range of emoji of text presentation, in order and apart: one\n\
         /// column wide unless VARIATION SELECTOR-16 asks for the emoji, which\n\
         /// takes two (`Emoji`, one column).\n\
         pub(super) static TEXT_EMOJI: [(char, char); {}] = [\n",
        emoji.len()
    );
    for (first, last, _) in &emoji {
        let _ = writeln!(out, "    ('\\u{{{first:x}}}', '\\u{{{last:x}}}'),");
    }
    out.push_str("];\n");
    out
}

/// Every file of the database and the table.
const PLACES: &[&str] = &[DIRECTORY, TABLE];

/// The table is what the files make, byte for byte, and the files read.
fn check(tree: &Tree) -> Vec<Finding> {
    let finding = |path: &str, message: String| Finding {
        path: path.to_owned(),
        line: 0,
        column: 0,
        rule: ID,
        message,
    };
    // A tree that holds none of it is the driver's to fail: a rule that
    // reads nothing is no pass.
    if tree.under(PLACES).next().is_none() {
        return Vec::new();
    }
    let mut texts = [""; 5];
    for (text, file) in texts.iter_mut().zip(FILES) {
        let path = format!("{DIRECTORY}{file}");
        match tree.file(&path).map(std::str::from_utf8) {
            Some(Ok(read)) => *text = read,
            Some(Err(_)) => {
                return vec![finding(&path, Error::Unreadable { file }.to_string())];
            }
            None => {
                return vec![finding(
                    &path,
                    "the table's file of the Unicode Character Database is missing: put Unicode's \
                     file of the version the others are of here"
                        .to_owned(),
                )];
            }
        }
    }
    let licence = match licence(tree) {
        Ok(licence) => licence,
        Err(error) => return vec![finding(TABLE, error.to_string())],
    };
    match generated_under(texts, &licence) {
        Err(error) => vec![finding(DIRECTORY, error.to_string())],
        Ok(table) if tree.file(TABLE) == Some(table.as_bytes()) => Vec::new(),
        Ok(_) => vec![finding(
            TABLE,
            "the table is not what the Unicode Character Database's files beside it make: run \
             cargo xtask fix, and change the files or the generator, never the table"
                .to_owned(),
        )],
    }
}

/// A small database: its five files, in [`DIRECTORY`], with a control, a
/// mark, two wide characters and an emoji of text presentation.
const SMALL: [(&str, &str); 5] = [
    (
        "crates/atomos-terminal-text/data/character-database/DerivedGeneralCategory.txt",
        "# DerivedGeneralCategory-17.0.0.txt\n0000..001F ; Cc # controls\n0300 ; Mn\n",
    ),
    (
        "crates/atomos-terminal-text/data/character-database/EastAsianWidth.txt",
        "# EastAsianWidth-17.0.0.txt\n4E00..4E01 ; W # wide\n",
    ),
    (
        "crates/atomos-terminal-text/data/character-database/emoji-data.txt",
        "# emoji-data.txt\n# Version: 17.0\n2764 ; Emoji\n",
    ),
    (
        "crates/atomos-terminal-text/data/character-database/HangulSyllableType.txt",
        "# HangulSyllableType-17.0.0.txt\n",
    ),
    (
        "crates/atomos-terminal-text/data/character-database/DerivedCoreProperties.txt",
        "# DerivedCoreProperties-17.0.0.txt\n",
    ),
];

/// The table [`SMALL`] makes.
const SMALL_TABLE: &str = "// SPDX-License-Identifier: MIT OR Apache-2.0\n\
     \n\
     //! The columns of every character that takes none or two, made from\n\
     //! the Unicode Character Database 17.0.0's files in\n\
     //! `data/character-database/` by `cargo xtask fix`\n\
     //! (`atomos_conformance::character_database`), which the lint stage\n\
     //! holds it to byte for byte: never edited by hand.\n\
     \n\
     /// The version of the Unicode Character Database the table is made\n\
     /// from.\n\
     pub(super) const VERSION: &str = \"17.0.0\";\n\
     \n\
     /// Every range of characters that takes no column or two, in order\n\
     /// and apart: its first, its last and its columns. Every other\n\
     /// character takes one.\n\
     pub(super) static RANGES: [(char, char, u8); 3] = [\n\
     \x20   ('\\u{0}', '\\u{1f}', 0),\n\
     \x20   ('\\u{300}', '\\u{300}', 0),\n\
     \x20   ('\\u{4e00}', '\\u{4e01}', 2),\n\
     ];\n\
     \n\
     /// Every range of emoji of text presentation, in order and apart: one\n\
     /// column wide unless VARIATION SELECTOR-16 asks for the emoji, which\n\
     /// takes two (`Emoji`, one column).\n\
     pub(super) static TEXT_EMOJI: [(char, char); 1] = [\n\
     \x20   ('\\u{2764}', '\\u{2764}'),\n\
     ];\n";

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    paragraph: "\u{a7}6b",
    holds: "the width table is what the Unicode Character Database's files make of it, byte for \
            byte",
    // Positive (decision 0279): the table is matched to what its generator
    // makes of the files the tree holds.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: PLACES,
    check,
    breakers: &[
        Case {
            name: "a table edited by hand",
            files: &{
                let [general, width, emoji, hangul, core] = SMALL;
                [
                    general,
                    width,
                    emoji,
                    hangul,
                    core,
                    (TABLE, "// Edited by hand.\n"),
                ]
            },
            links: &[],
        },
        Case {
            name: "a file of another version than the rest",
            files: &{
                let [_, width, emoji, hangul, core] = SMALL;
                [
                    (
                        "crates/atomos-terminal-text/data/character-database/\
                         DerivedGeneralCategory.txt",
                        "# DerivedGeneralCategory-16.0.0.txt\n",
                    ),
                    width,
                    emoji,
                    hangul,
                    core,
                    (TABLE, SMALL_TABLE),
                ]
            },
            links: &[],
        },
        Case {
            name: "a file of the database missing",
            files: &{
                let [general, width, emoji, hangul, _] = SMALL;
                [general, width, emoji, hangul, (TABLE, SMALL_TABLE)]
            },
            links: &[],
        },
    ],
    passers: &[Case {
        name: "the table the files make",
        files: &{
            let [general, width, emoji, hangul, core] = SMALL;
            [general, width, emoji, hangul, core, (TABLE, SMALL_TABLE)]
        },
        links: &[],
    }],
};

#[cfg(test)]
mod tests {
    use super::{
        DIRECTORY, Entry, Error, MANIFEST, SMALL, SMALL_TABLE, TABLE, check, generated_under, held,
        licence, read,
    };
    use crate::Tree;

    /// Verifies: REQ-OUT-4 and REQ-CI-41. Technique: partition (the
    /// table's crate a member of its own licence, the table in no member,
    /// no workspace manifest with a table that names its licence and with
    /// one that names none). Oracle: specification (C-LICENCE-2: a file
    /// carries its crate's licence, the workspace's outside a crate, and is
    /// not judged where no manifest says one) -- the table the check holds
    /// the tree to says that licence in its header.
    #[test]
    fn the_table_carries_the_licence_its_crate_is_published_under() {
        let root =
            "[workspace]\nmembers = [MEMBERS]\n\n[workspace.package]\nlicense = \"Apache-2.0\"\n";
        let manifest =
            "[package]\nname = \"atomos-terminal-text\"\nlicense = \"MIT OR Apache-2.0\"\n";
        let small = SMALL.map(|(_, text)| text);
        let database = || {
            let mut tree = Tree::new();
            for (path, text) in SMALL {
                tree.insert(path, text);
            }
            tree
        };
        for (case, members, held, said) in [
            (
                "its crate's own",
                "\"crates/atomos-terminal-text\"",
                true,
                "MIT OR Apache-2.0",
            ),
            ("the workspace's, in no member", "", false, "Apache-2.0"),
        ] {
            let mut tree = database();
            tree.insert("Cargo.toml", root.replace("MEMBERS", members));
            if held {
                tree.insert(MANIFEST, manifest);
            }
            assert_eq!(licence(&tree), Ok(said.to_owned()), "{case}");
            let table = generated_under(small, said).expect("it generates");
            assert!(
                table.starts_with(&format!("// SPDX-License-Identifier: {said}\n")),
                "{case}"
            );
            tree.insert(TABLE, table);
            assert!(check(&tree).is_empty(), "{case}");
            tree.insert(
                TABLE,
                generated_under(small, "MPL-2.0").expect("it generates"),
            );
            assert_eq!(check(&tree).len(), 1, "{case}: another licence's table");
        }
        let mut unsaid = database();
        assert_eq!(licence(&unsaid), Err(Error::Unlicensed), "nothing says one");
        unsaid.insert(
            TABLE,
            generated_under(small, "MPL-2.0").expect("it generates"),
        );
        assert_eq!(
            licence(&unsaid),
            Ok("MPL-2.0".to_owned()),
            "no manifest: the table's own"
        );
        assert!(check(&unsaid).is_empty(), "no manifest: the table's own");
        let headless = SMALL_TABLE
            .split_once('\n')
            .map(|(_, rest)| rest)
            .expect("a first line");
        unsaid.insert(TABLE, headless);
        assert_eq!(
            check(&unsaid)
                .into_iter()
                .map(|finding| finding.message)
                .collect::<Vec<_>>(),
            [Error::Unlicensed.to_string()],
            "no manifest, and a table that names none"
        );
    }

    /// Verifies: REQ-OUT-4. Technique: syntax (each production of a line:
    /// a code point, a range, a value, more fields, a comment, a blank
    /// line). Oracle: specification (the Unicode Character Database's
    /// format, UAX #44 §4.2).
    #[test]
    fn a_file_reads_as_its_version_and_its_ranges() {
        let database = read(
            "# EastAsianWidth-17.0.0.txt\n# Date: 2025\n\n# @missing: 0000..10FFFF; N\n\
             0020 ; Na # Zs SPACE\n4E00..9FFF;W\n1F600 ; W ; extra\n10FFFF;N\n",
        )
        .expect("it reads");
        assert_eq!(database.version, "17.0.0");
        assert_eq!(
            database.entries,
            [
                Entry {
                    first: 0x20,
                    last: 0x20,
                    value: "Na"
                },
                Entry {
                    first: 0x4e00,
                    last: 0x9fff,
                    value: "W"
                },
                Entry {
                    first: 0x1_f600,
                    last: 0x1_f600,
                    value: "W"
                },
                Entry {
                    first: 0x10_ffff,
                    last: 0x10_ffff,
                    value: "N"
                },
            ]
        );
        assert_eq!(
            read("# emoji-data.txt\n# Version: 17.0\n").map(|database| database.version),
            Ok("17.0")
        );
    }

    /// Verifies: REQ-OUT-4. Technique: syntax (each production mutated),
    /// boundary (the last code point and the one past it). Oracle:
    /// specification.
    #[test]
    fn a_line_that_is_no_range_and_value_is_refused_by_its_number() {
        let header = "# PropList-17.0.0.txt\n";
        for (line, refused) in [
            ("0041", Error::Malformed { line: 2 }),
            ("0041 ;", Error::Malformed { line: 2 }),
            ("41 ; X", Error::Malformed { line: 2 }),
            ("0041..; X", Error::Malformed { line: 2 }),
            ("00G1 ; X", Error::Malformed { line: 2 }),
            ("1000000 ; X", Error::Malformed { line: 2 }),
            ("0042..0041 ; X", Error::Range { line: 2 }),
            ("110000 ; X", Error::Range { line: 2 }),
        ] {
            assert_eq!(read(&format!("{header}{line}\n")), Err(refused), "{line}");
        }
        for header in [
            "",
            "# PropList.txt\n",
            "# PropList-.txt\n",
            "# PropList-17..0.txt\n",
            "# emoji-data.txt\n# Version: \n",
            "# emoji-data.txt\n0041 ; X\n# Version: 17.0\n",
        ] {
            assert_eq!(read(header), Err(Error::Unversioned), "{header:?}");
        }
    }

    /// The files of a database of `version`, `emoji` the emoji's, with the
    /// lines given.
    fn texts(version: &str, emoji: &str, lines: [&str; 5]) -> [String; 5] {
        let headers = [
            format!("# DerivedGeneralCategory-{version}.txt\n"),
            format!("# EastAsianWidth-{version}.txt\n"),
            format!("# emoji-data.txt\n# Version: {emoji}\n"),
            format!("# HangulSyllableType-{version}.txt\n"),
            format!("# DerivedCoreProperties-{version}.txt\n"),
        ];
        let mut texts = headers;
        for (text, lines) in texts.iter_mut().zip(lines) {
            text.push_str(lines);
        }
        texts
    }

    /// The table `texts` make, as its ranges' lines and its emoji's.
    fn ranges(texts: &[String; 5]) -> (Vec<String>, Vec<String>) {
        let table = generated_under(texts.each_ref().map(String::as_str), "Apache-2.0")
            .expect("it generates");
        let (ranges, emoji) = table
            .split_once("pub(super) static TEXT_EMOJI")
            .expect("both tables");
        let lines = |text: &str| {
            text.lines()
                .filter(|line| line.starts_with("    ("))
                .map(str::trim)
                .map(str::to_owned)
                .collect()
        };
        (lines(ranges), lines(emoji))
    }

    /// Verifies: REQ-OUT-3, REQ-OUT-4. Technique: decision-table (every
    /// rule of the columns, and each exception to it). Oracle:
    /// specification (the rules the module documents).
    #[test]
    fn each_rule_of_the_columns_gives_its_width_and_its_exceptions_theirs() {
        let texts = texts(
            "17.0.0",
            "17.0",
            [
                "0000..001F ; Cc\n007F..009F ; Cc\n00AD ; Cf\n0300..0301 ; Mn\n0488 ; Me\n\
                 0600 ; Cf\n200B ; Cf\n3099 ; Mn\n3164 ; Lo\nFFF9 ; Cf\n",
                "3099 ; W\n4E00..4E01 ; W\nFF01 ; F\n1F1E6 ; N\n",
                "0023 ; Emoji\n1F1E6 ; Emoji_Presentation\n1F1E6 ; Emoji\n",
                "1160 ; V\n11A8 ; T\n1100 ; L\n",
                "00AD ; Default_Ignorable_Code_Point\n200B ; Default_Ignorable_Code_Point\n\
                 3164 ; Default_Ignorable_Code_Point\n",
            ],
        );
        let (ranges, emoji) = ranges(&texts);
        assert_eq!(
            ranges,
            [
                r"('\u{0}', '\u{1f}', 0),",
                r"('\u{7f}', '\u{9f}', 0),",
                r"('\u{300}', '\u{301}', 0),",
                r"('\u{488}', '\u{488}', 0),",
                r"('\u{1160}', '\u{1160}', 0),",
                r"('\u{11a8}', '\u{11a8}', 0),",
                r"('\u{200b}', '\u{200b}', 0),",
                r"('\u{3099}', '\u{3099}', 0),",
                r"('\u{4e00}', '\u{4e01}', 2),",
                r"('\u{ff01}', '\u{ff01}', 2),",
                r"('\u{1f1e6}', '\u{1f1e6}', 2),",
            ],
            "the soft hyphen, a format character that is not default ignorable -- a \
             concatenation mark, an annotation -- a default ignorable letter and a leading jamo \
             are drawn; a mark East Asian Width calls wide takes none; a regional indicator \
             takes two"
        );
        assert_eq!(
            emoji,
            [r"('\u{23}', '\u{23}'),"],
            "the wide one is no text emoji"
        );
    }

    /// Verifies: REQ-OUT-4. Technique: partition (versions that agree and
    /// that do not). Oracle: specification.
    #[test]
    fn the_files_must_be_of_one_version_of_unicode() {
        let empty = ["", "", "", "", ""];
        for (version, emoji) in [
            ("17.0.0", "17.0"),
            ("17.0.0", "17"),
            ("17.0.0", "17.0.0"),
            ("16.0", "16.0"),
        ] {
            let texts = texts(version, emoji, empty);
            assert!(
                generated_under(texts.each_ref().map(String::as_str), "Apache-2.0").is_ok(),
                "{version} and {emoji}"
            );
        }
        for (version, emoji) in [("17.0.0", "16.0"), ("17.0.0", "17.1"), ("17.0.0", "17.0.1")] {
            let texts = texts(version, emoji, empty);
            assert_eq!(
                generated_under(texts.each_ref().map(String::as_str), "Apache-2.0"),
                Err(Error::Versions {
                    file: "emoji-data.txt",
                    version: emoji.to_owned(),
                    first: "DerivedGeneralCategory.txt",
                    expected: version.to_owned(),
                }),
                "{version} and {emoji}"
            );
        }
        let mut texts = texts("17.0.0", "17.0", empty);
        texts[3].push_str("zz ; V\n");
        assert_eq!(
            generated_under(texts.each_ref().map(String::as_str), "Apache-2.0")
                .map_err(|error| error.to_string()),
            Err(
                "HangulSyllableType.txt: line 2 is not a range of code points, a semicolon and \
                 a value"
                    .to_owned()
            )
        );
    }

    /// Verifies: REQ-OUT-4. Technique: decision-table (a file held as
    /// published; in a stripped file a line of data with a comment, one
    /// without, a comment line, an empty line, and a last line with no line
    /// feed). Oracle: specification (`held` as documented).
    #[test]
    fn a_stripped_file_loses_only_the_comments_after_its_data() {
        let published = "# emoji-data.txt\n# Version: 18.0\n\n0023 ; Emoji # E0.0 [1] (#\u{fe0f}) hash\n\
                         1F600 ; Emoji_Presentation  \n1F601 ; Emoji # last";
        assert_eq!(held("EastAsianWidth.txt", published), published);
        let stripped = held("emoji-data.txt", published);
        assert_eq!(
            stripped,
            "# emoji-data.txt\n# Version: 18.0\n\n0023 ; Emoji\n1F600 ; Emoji_Presentation\n1F601 ; \
             Emoji"
        );
        assert_eq!(held("emoji-data.txt", &stripped), stripped, "a fixed point");
        assert_eq!(
            read(&stripped).map(|database| database.entries),
            read(published).map(|database| database.entries),
            "the data unchanged"
        );
    }

    /// Verifies: REQ-OUT-4. Technique: stress (four thousand lines, each of
    /// the whole code space, in two files). Oracle: a bound on the time, the
    /// testkit's for an answer: a line costs one fill of its range, about a
    /// second for them all, where a step for each of its code points took
    /// minutes.
    #[test]
    fn a_line_of_the_whole_code_space_is_marked_at_once() {
        let wide = "0000..10FFFF ; W\n".repeat(4000);
        let format = "0000..10FFFF ; Cf\n".repeat(4000);
        let texts = texts("18.0.0", "18.0", [&format, &wide, "", "", ""]);
        let started = std::time::Instant::now();
        let table = generated_under(texts.each_ref().map(String::as_str), "Apache-2.0")
            .expect("it generates");
        assert!(
            started.elapsed() < atomos_testkit::timeout::Timeout::Answer.duration(),
            "{:?}",
            started.elapsed()
        );
        assert!(
            table.contains(r"('\u{0}', '\u{10ffff}', 2),"),
            "every code point wide"
        );
    }

    /// Verifies: REQ-OUT-4. Technique: error guessing (a file of the
    /// database that is not UTF-8, which no breaker's text can hold).
    /// Oracle: specification (the finding names the file).
    #[test]
    fn a_file_of_the_database_that_is_no_text_is_found() {
        let mut tree = Tree::new();
        for (path, text) in SMALL {
            tree.insert(path, text);
        }
        tree.insert(TABLE, SMALL_TABLE);
        assert!(check(&tree).is_empty(), "the small database passes");
        let path = format!("{DIRECTORY}EastAsianWidth.txt");
        tree.insert(path.clone(), &b"# EastAsianWidth-17.0.0.txt\n\xff\n"[..]);
        let found: Vec<(String, String)> = check(&tree)
            .into_iter()
            .map(|finding| (finding.path, finding.message))
            .collect();
        assert_eq!(
            found,
            [(
                path,
                Error::Unreadable {
                    file: "EastAsianWidth.txt"
                }
                .to_string()
            )]
        );
    }
}
