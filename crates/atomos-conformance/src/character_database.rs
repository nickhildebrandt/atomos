// SPDX-License-Identifier: Apache-2.0

//! §6b, the columns a terminal draws a character in: `atomos-terminal-text`'s
//! table, generated from the Unicode Character Database's files that crate
//! holds and held to them byte for byte (archreview R26-9, REQ-OUT-4).
//!
//! The files are Unicode's as it publishes them, each named in
//! [`FILES`]; [`read`] reads one -- its version, from its header, and each
//! line's range of code points with the value of its property -- and
//! [`generated`] makes the table of them by the rules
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
//! VARIATION SELECTOR-16 widens. `cargo xtask ci --fix` writes the table;
//! the rule fails a table that is not what the files make, and files that
//! do not read.
//!
//! The same rule holds the crate's second table, [`GRAPHEME_TABLE`], to
//! what [`grapheme_generated`] makes of [`GRAPHEME_FILES`]: what Unicode
//! Standard Annex #29's rules of extended grapheme clusters ask of each
//! character -- its `Grapheme_Cluster_Break`, its `Indic_Conjunct_Break`
//! (`InCB`, for rule `GB9c`) and whether it is `Extended_Pictographic` (for
//! rule GB11). A tree that holds neither `GraphemeBreakProperty.txt` nor
//! that table has no second table to hold; one that holds either is held
//! to both.

use std::fmt::Write as _;

use crate::{Case, Class, Finding, Reach, Rule, Set, Tree};

/// The paragraph.
const ID: &str = "C-UNICODE-1";

/// Where the files are, from the repository's root.
pub const DIRECTORY: &str = "crates/atomos-terminal-text/data/character-database/";

/// The table generated from them, from the repository's root.
pub const TABLE: &str = "crates/atomos-terminal-text/src/columns/table.rs";

/// The files of the database the table is made from, by their names in
/// [`DIRECTORY`], in the order [`generated`] takes their texts.
pub const FILES: [&str; 5] = [
    "DerivedGeneralCategory.txt",
    "EastAsianWidth.txt",
    "emoji-data.txt",
    "HangulSyllableType.txt",
    "DerivedCoreProperties.txt",
];

/// The table of grapheme clusters generated from them, from the
/// repository's root.
pub const GRAPHEME_TABLE: &str = "crates/atomos-terminal-text/src/grapheme/table.rs";

/// The files of the database the table of grapheme clusters is made from,
/// by their names in [`DIRECTORY`], in the order [`grapheme_generated`]
/// takes their texts: `Grapheme_Cluster_Break`, `Extended_Pictographic`
/// and `Indic_Conjunct_Break`'s.
pub const GRAPHEME_FILES: [&str; 3] = [
    "GraphemeBreakProperty.txt",
    "emoji-data.txt",
    "DerivedCoreProperties.txt",
];

/// The values of `Grapheme_Cluster_Break` as the database writes them, each
/// with the name of the variant of `atomos-terminal-text`'s `Cluster` the
/// table writes for it. The first, `Other`, is every character no line
/// names.
const CLUSTER_BREAKS: [(&str, &str); 14] = [
    ("Other", "Other"),
    ("CR", "Cr"),
    ("LF", "Lf"),
    ("Control", "Control"),
    ("Extend", "Extend"),
    ("ZWJ", "Zwj"),
    ("Regional_Indicator", "RegionalIndicator"),
    ("Prepend", "Prepend"),
    ("SpacingMark", "SpacingMark"),
    ("L", "L"),
    ("V", "V"),
    ("T", "T"),
    ("LV", "Lv"),
    ("LVT", "Lvt"),
];

/// The values of `Indic_Conjunct_Break` as the database writes them, each
/// with the name of the variant of `atomos-terminal-text`'s `Conjunct` the
/// table writes for it. The first, `None`, is every character no line
/// names.
const CONJUNCT_BREAKS: [(&str, &str); 4] = [
    ("None", "None"),
    ("Linker", "Linker"),
    ("Consonant", "Consonant"),
    ("Extend", "Extend"),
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
    /// The line's third field, where it has one that is not empty: the
    /// value of a property whose name is the second, as `Linker` of
    /// `InCB; Linker`.
    pub third: Option<&'a str>,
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
    /// A file gives a property a value the rules of grapheme clusters the
    /// generator knows do not name: a version of Unicode whose rules the
    /// generator has not been taught.
    #[error(
        "{file} gives {property} the value {value:?}, which the rules of grapheme clusters the \
         generator knows do not name: teach the generator and atomos-terminal-text's grapheme \
         module the version's rules (Unicode Standard Annex #29)"
    )]
    Unknown {
        /// The file.
        file: &'static str,
        /// The property: `Grapheme_Cluster_Break`, `InCB`.
        property: &'static str,
        /// The value it gives, empty where the line gives none.
        value: String,
    },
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
        let third = fields.next().filter(|third| !third.is_empty());
        let (first, last) = range.split_once("..").unwrap_or((range, range));
        let (first, last) = (code_point(first), code_point(last));
        let (Some(first), Some(last)) = (first, last) else {
            return Err(Error::Malformed { line: number });
        };
        if first > last || last > LAST {
            return Err(Error::Range { line: number });
        }
        entries.push(Entry {
            first,
            last,
            value,
            third,
        });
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

/// The file `file`'s text read ([`read`]), a refusal naming the file.
fn read_named<'a>(file: &'static str, text: &'a str) -> Result<Database<'a>, Error> {
    read(text).map_err(|why| Error::Unread {
        file,
        why: Box::new(why),
    })
}

/// The version of Unicode `databases` are of, each read from the file of
/// `files` at its place: the first's, which every other agrees with -- a
/// version without an update, `18.0`, agreeing with each of its updates.
fn agreed<'a>(files: &[&'static str], databases: &[Database<'a>]) -> Result<&'a str, Error> {
    let (Some(&first), Some(database)) = (files.first(), databases.first()) else {
        return Err(Error::Unversioned);
    };
    let version = database.version;
    for (&file, database) in files.iter().zip(databases) {
        let agrees = database.version == version
            || version
                .strip_prefix(database.version)
                .is_some_and(|update| update.starts_with('.'));
        if !agrees {
            return Err(Error::Versions {
                file,
                version: database.version.to_owned(),
                first,
                expected: version.to_owned(),
            });
        }
    }
    Ok(version)
}

/// The table, as `atomos-terminal-text` holds it in [`TABLE`], made from
/// the files' texts in the order of [`FILES`].
///
/// # Errors
///
/// A file that does not read ([`read`]), and files of different versions of
/// Unicode -- a version without an update, `18.0`, agreeing with each of
/// its updates.
pub fn generated(texts: [&str; 5]) -> Result<String, Error> {
    let [categories, east_asian, emoji, hangul, core] = texts;
    let [
        categories_file,
        east_asian_file,
        emoji_file,
        hangul_file,
        core_file,
    ] = FILES;
    let databases = [
        read_named(categories_file, categories)?,
        read_named(east_asian_file, east_asian)?,
        read_named(emoji_file, emoji)?,
        read_named(hangul_file, hangul)?,
        read_named(core_file, core)?,
    ];
    let version = agreed(&FILES, &databases)?;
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
    Ok(written(version, &columns, &text_emoji))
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

/// The table's text.
fn written(version: &str, columns: &[u8], text_emoji: &[bool]) -> String {
    let ranges = runs(columns, |columns| columns != 1);
    let emoji = runs(text_emoji, |emoji| emoji);
    let mut out = String::new();
    let _ = write!(
        out,
        "// SPDX-License-Identifier: Apache-2.0\n\n\
         //! The columns of every character that takes none or two, made from\n\
         //! the Unicode Character Database {version}'s files in\n\
         //! `data/character-database/` by `cargo xtask ci --fix`\n\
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

/// The table of grapheme clusters, as `atomos-terminal-text` holds it in
/// [`GRAPHEME_TABLE`], made from the files' texts in the order of
/// [`GRAPHEME_FILES`]: each character's `Grapheme_Cluster_Break` (`Other`
/// where no line names it), its `Indic_Conjunct_Break` (`InCB`, `None`
/// where no line names it), and whether it is `Extended_Pictographic`, in
/// a table of ranges each.
///
/// # Errors
///
/// A file that does not read ([`read`]), files of different versions of
/// Unicode, as [`generated`] has it, and a value of `Grapheme_Cluster_Break`
/// or of `InCB` that the rules the generator knows do not name
/// ([`Error::Unknown`]).
pub fn grapheme_generated(texts: [&str; 3]) -> Result<String, Error> {
    let [breaks, emoji, core] = texts;
    let [breaks_file, emoji_file, core_file] = GRAPHEME_FILES;
    let databases = [
        read_named(breaks_file, breaks)?,
        read_named(emoji_file, emoji)?,
        read_named(core_file, core)?,
    ];
    let version = agreed(&GRAPHEME_FILES, &databases)?;
    let [breaks, emoji, core] = &databases;
    // Each character's two values by their places in CLUSTER_BREAKS and
    // CONJUNCT_BREAKS, the default the first, and whether it is a
    // pictograph; each line's range marked in one fill, as the width
    // table's are.
    let mut clusters = vec![0_u8; CODE_POINTS];
    let mut conjuncts = vec![0_u8; CODE_POINTS];
    let mut pictographs = vec![false; CODE_POINTS];
    let place = |values: &[(&str, &str)], value: &str| {
        values
            .iter()
            .zip(0_u8..)
            .find(|((name, _), _)| *name == value)
            .map(|(_, at)| at)
    };
    for entry in &breaks.entries {
        let at = place(&CLUSTER_BREAKS, entry.value).ok_or_else(|| Error::Unknown {
            file: breaks_file,
            property: "Grapheme_Cluster_Break",
            value: entry.value.to_owned(),
        })?;
        clusters.get_mut(entry.span()).unwrap_or_default().fill(at);
    }
    for entry in core.entries.iter().filter(|entry| entry.value == "InCB") {
        let value = entry.third.unwrap_or_default();
        let at = place(&CONJUNCT_BREAKS, value).ok_or_else(|| Error::Unknown {
            file: core_file,
            property: "InCB",
            value: value.to_owned(),
        })?;
        conjuncts.get_mut(entry.span()).unwrap_or_default().fill(at);
    }
    for entry in emoji
        .entries
        .iter()
        .filter(|entry| entry.value == "Extended_Pictographic")
    {
        pictographs
            .get_mut(entry.span())
            .unwrap_or_default()
            .fill(true);
    }
    Ok(grapheme_written(
        version,
        &clusters,
        &conjuncts,
        &pictographs,
    ))
}

/// The table of grapheme clusters' text, from each character's values as
/// [`grapheme_generated`] places them: three tables, each of the ranges of
/// characters alike in one property, so that every row is short.
fn grapheme_written(
    version: &str,
    clusters: &[u8],
    conjuncts: &[u8],
    pictographs: &[bool],
) -> String {
    let mut out = String::new();
    let _ = write!(
        out,
        "// SPDX-License-Identifier: Apache-2.0\n\n\
         //! What the rules of extended grapheme clusters ask of each character,\n\
         //! made from the Unicode Character Database {version}'s files in\n\
         //! `data/character-database/` by `cargo xtask ci --fix`\n\
         //! (`atomos_conformance::character_database`), which the lint stage\n\
         //! holds it to byte for byte: never edited by hand.\n\n\
         use super::{{Cluster, Conjunct}};\n\n\
         /// The version of the Unicode Character Database the table is made\n\
         /// from.\n\
         pub(super) const VERSION: &str = \"{version}\";\n"
    );
    // Each property's ranges, its values' variants by their places, which
    // the generator gave them; the first place the default no range holds.
    for (name, kind, property, values, places) in [
        (
            "CLUSTERS",
            "Cluster",
            "Grapheme_Cluster_Break",
            &CLUSTER_BREAKS[..],
            clusters,
        ),
        (
            "CONJUNCTS",
            "Conjunct",
            "Indic_Conjunct_Break",
            &CONJUNCT_BREAKS[..],
            conjuncts,
        ),
    ] {
        let ranges = runs(places, |place| place != 0);
        let default = values.first().map_or("", |(_, variant)| variant);
        let _ = write!(
            out,
            "\n/// Every range of characters of one `{property}` but\n\
             /// `{default}`, in order and apart: its first, its last and the value.\n\
             pub(super) static {name}: [(char, char, {kind}); {}] = [\n",
            ranges.len()
        );
        for (first, last, place) in ranges {
            let variant = values
                .get(usize::from(place))
                .map_or("", |(_, variant)| variant);
            let _ = writeln!(
                out,
                "    ('\\u{{{first:x}}}', '\\u{{{last:x}}}', {kind}::{variant}),"
            );
        }
        out.push_str("];\n");
    }
    let ranges = runs(pictographs, |pictograph| pictograph);
    let _ = write!(
        out,
        "\n/// Every range of characters that are `Extended_Pictographic`, in\n\
         /// order and apart: its first and its last.\n\
         pub(super) static PICTOGRAPHS: [(char, char); {}] = [\n",
        ranges.len()
    );
    for (first, last, _) in ranges {
        let _ = writeln!(out, "    ('\\u{{{first:x}}}', '\\u{{{last:x}}}'),");
    }
    out.push_str("];\n");
    out
}

/// Every file of the database and the tables.
const PLACES: &[&str] = &[DIRECTORY, TABLE, GRAPHEME_TABLE];

/// A finding of the rule at `path`.
fn finding(path: &str, message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line: 0,
        column: 0,
        rule: ID,
        message,
    }
}

/// The texts of `files` in [`DIRECTORY`] of `tree`, in their order, or the
/// finding of the first that is missing or no text.
fn held_texts<'a, const N: usize>(
    tree: &'a Tree,
    files: [&'static str; N],
) -> Result<[&'a str; N], Finding> {
    let mut texts = [""; N];
    for (text, file) in texts.iter_mut().zip(files) {
        let path = format!("{DIRECTORY}{file}");
        *text = match tree.file(&path).map(std::str::from_utf8) {
            Some(Ok(read)) => read,
            Some(Err(_)) => return Err(finding(&path, Error::Unreadable { file }.to_string())),
            None => {
                return Err(finding(
                    &path,
                    "a table's file of the Unicode Character Database is missing: put Unicode's \
                     file of the version the others are of here"
                        .to_owned(),
                ));
            }
        };
    }
    Ok(texts)
}

/// The finding of `table` in `tree` that is not, byte for byte, what
/// `made` is -- the table its generator made, or the finding that kept it
/// from being made.
fn compared(tree: &Tree, table: &str, made: Result<String, Finding>) -> Option<Finding> {
    match made {
        Err(finding) => Some(finding),
        Ok(made) if tree.file(table) == Some(made.as_bytes()) => None,
        Ok(_) => Some(finding(
            table,
            "the table is not what the Unicode Character Database's files beside it make: run \
             cargo xtask ci --fix, and change the files or the generator, never the table"
                .to_owned(),
        )),
    }
}

/// Each table is what the files make, byte for byte, and the files read.
fn check(tree: &Tree) -> Vec<Finding> {
    // A tree that holds none of it is the driver's to fail: a rule that
    // reads nothing is no pass.
    if tree.under(PLACES).next().is_none() {
        return Vec::new();
    }
    let unmade = |error: Error| finding(DIRECTORY, error.to_string());
    let width = held_texts(tree, FILES).and_then(|texts| generated(texts).map_err(unmade));
    let mut findings: Vec<Finding> = compared(tree, TABLE, width).into_iter().collect();
    let [breaks, ..] = GRAPHEME_FILES;
    let holds_graphemes =
        tree.file(&format!("{DIRECTORY}{breaks}")).is_some() || tree.file(GRAPHEME_TABLE).is_some();
    if holds_graphemes {
        let graphemes = held_texts(tree, GRAPHEME_FILES)
            .and_then(|texts| grapheme_generated(texts).map_err(unmade));
        // A file both tables are made of is found once.
        if let Some(found) = compared(tree, GRAPHEME_TABLE, graphemes)
            && !findings.contains(&found)
        {
            findings.push(found);
        }
    }
    findings
}

/// A small database: its five files of the width table, in [`DIRECTORY`],
/// with a control, a mark, two wide characters and an emoji of text
/// presentation -- and, for the table of grapheme clusters, a pictograph,
/// a virama and marks that extend a conjunct.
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
        "# emoji-data.txt\n# Version: 17.0\n2764 ; Emoji\n2764 ; Extended_Pictographic\n",
    ),
    (
        "crates/atomos-terminal-text/data/character-database/HangulSyllableType.txt",
        "# HangulSyllableType-17.0.0.txt\n",
    ),
    (
        "crates/atomos-terminal-text/data/character-database/DerivedCoreProperties.txt",
        "# DerivedCoreProperties-17.0.0.txt\n0300..036F ; InCB; Extend\n\
         094D ; InCB; Linker # virama\n",
    ),
];

/// The small database's `Grapheme_Cluster_Break`: a carriage return,
/// combining marks and the regional indicators.
const SMALL_BREAKS: (&str, &str) = (
    "crates/atomos-terminal-text/data/character-database/GraphemeBreakProperty.txt",
    "# GraphemeBreakProperty-17.0.0.txt\n000D ; CR # cr\n0300..036F ; Extend\n\
     1F1E6..1F1FF ; Regional_Indicator\n",
);

/// The table of grapheme clusters [`SMALL`] and [`SMALL_BREAKS`] make.
const SMALL_GRAPHEME_TABLE: &str = "// SPDX-License-Identifier: Apache-2.0\n\
     \n\
     //! What the rules of extended grapheme clusters ask of each character,\n\
     //! made from the Unicode Character Database 17.0.0's files in\n\
     //! `data/character-database/` by `cargo xtask ci --fix`\n\
     //! (`atomos_conformance::character_database`), which the lint stage\n\
     //! holds it to byte for byte: never edited by hand.\n\
     \n\
     use super::{Cluster, Conjunct};\n\
     \n\
     /// The version of the Unicode Character Database the table is made\n\
     /// from.\n\
     pub(super) const VERSION: &str = \"17.0.0\";\n\
     \n\
     /// Every range of characters of one `Grapheme_Cluster_Break` but\n\
     /// `Other`, in order and apart: its first, its last and the value.\n\
     pub(super) static CLUSTERS: [(char, char, Cluster); 3] = [\n\
     \x20   ('\\u{d}', '\\u{d}', Cluster::Cr),\n\
     \x20   ('\\u{300}', '\\u{36f}', Cluster::Extend),\n\
     \x20   ('\\u{1f1e6}', '\\u{1f1ff}', Cluster::RegionalIndicator),\n\
     ];\n\
     \n\
     /// Every range of characters of one `Indic_Conjunct_Break` but\n\
     /// `None`, in order and apart: its first, its last and the value.\n\
     pub(super) static CONJUNCTS: [(char, char, Conjunct); 2] = [\n\
     \x20   ('\\u{300}', '\\u{36f}', Conjunct::Extend),\n\
     \x20   ('\\u{94d}', '\\u{94d}', Conjunct::Linker),\n\
     ];\n\
     \n\
     /// Every range of characters that are `Extended_Pictographic`, in\n\
     /// order and apart: its first and its last.\n\
     pub(super) static PICTOGRAPHS: [(char, char); 1] = [\n\
     \x20   ('\\u{2764}', '\\u{2764}'),\n\
     ];\n";

/// The table [`SMALL`] makes.
const SMALL_TABLE: &str = "// SPDX-License-Identifier: Apache-2.0\n\
     \n\
     //! The columns of every character that takes none or two, made from\n\
     //! the Unicode Character Database 17.0.0's files in\n\
     //! `data/character-database/` by `cargo xtask ci --fix`\n\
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
    holds: "the width table and the table of grapheme clusters are what the Unicode Character \
            Database's files make of them, byte for byte",
    // Positive (decision 0279): each table is matched to what its generator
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
        Case {
            name: "a table of grapheme clusters edited by hand",
            files: &{
                let [general, width, emoji, hangul, core] = SMALL;
                [
                    general,
                    width,
                    emoji,
                    hangul,
                    core,
                    (TABLE, SMALL_TABLE),
                    SMALL_BREAKS,
                    (GRAPHEME_TABLE, "// Edited by hand.\n"),
                ]
            },
            links: &[],
        },
        Case {
            name: "a table of grapheme clusters without the file it is made of",
            files: &{
                let [general, width, emoji, hangul, core] = SMALL;
                [
                    general,
                    width,
                    emoji,
                    hangul,
                    core,
                    (TABLE, SMALL_TABLE),
                    (GRAPHEME_TABLE, SMALL_GRAPHEME_TABLE),
                ]
            },
            links: &[],
        },
    ],
    passers: &[Case {
        name: "the tables the files make",
        files: &{
            let [general, width, emoji, hangul, core] = SMALL;
            [
                general,
                width,
                emoji,
                hangul,
                core,
                (TABLE, SMALL_TABLE),
                SMALL_BREAKS,
                (GRAPHEME_TABLE, SMALL_GRAPHEME_TABLE),
            ]
        },
        links: &[],
    }],
};

#[cfg(test)]
mod tests {
    use super::{
        DIRECTORY, Entry, Error, GRAPHEME_TABLE, SMALL, SMALL_BREAKS, SMALL_GRAPHEME_TABLE,
        SMALL_TABLE, TABLE, agreed, check, generated, grapheme_generated, held, read,
    };
    use crate::Tree;

    /// Verifies: REQ-OUT-4. Technique: syntax (each production of a line:
    /// a code point, a range, a value, more fields, an empty third field,
    /// a comment, a blank line). Oracle: specification (the Unicode
    /// Character Database's format, UAX #44 §4.2).
    #[test]
    fn a_file_reads_as_its_version_and_its_ranges() {
        let database = read(
            "# EastAsianWidth-17.0.0.txt\n# Date: 2025\n\n# @missing: 0000..10FFFF; N\n\
             0020 ; Na # Zs SPACE\n4E00..9FFF;W\n1F600 ; W ; extra\n094D ; InCB; Linker # \
             virama\n10FFFF;N;\n",
        )
        .expect("it reads");
        assert_eq!(database.version, "17.0.0");
        assert_eq!(
            database.entries,
            [
                Entry {
                    first: 0x20,
                    last: 0x20,
                    value: "Na",
                    third: None,
                },
                Entry {
                    first: 0x4e00,
                    last: 0x9fff,
                    value: "W",
                    third: None,
                },
                Entry {
                    first: 0x1_f600,
                    last: 0x1_f600,
                    value: "W",
                    third: Some("extra"),
                },
                Entry {
                    first: 0x94d,
                    last: 0x94d,
                    value: "InCB",
                    third: Some("Linker"),
                },
                Entry {
                    first: 0x10_ffff,
                    last: 0x10_ffff,
                    value: "N",
                    third: None,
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

    /// Verifies: REQ-OUT-4. Technique: boundary (no file at all). Oracle:
    /// specification (a database of no file has no version to agree on).
    #[test]
    fn no_file_has_no_version() {
        assert_eq!(agreed(&[], &[]), Err(Error::Unversioned));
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
        let table = generated(texts.each_ref().map(String::as_str)).expect("it generates");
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
                generated(texts.each_ref().map(String::as_str)).is_ok(),
                "{version} and {emoji}"
            );
        }
        for (version, emoji) in [("17.0.0", "16.0"), ("17.0.0", "17.1"), ("17.0.0", "17.0.1")] {
            let texts = texts(version, emoji, empty);
            assert_eq!(
                generated(texts.each_ref().map(String::as_str)),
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
            generated(texts.each_ref().map(String::as_str)).map_err(|error| error.to_string()),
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
        let table = generated(texts.each_ref().map(String::as_str)).expect("it generates");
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

    /// The files of the table of grapheme clusters of `version`, `emoji`
    /// the emoji's, with the lines given.
    fn grapheme_texts(version: &str, emoji: &str, lines: [&str; 3]) -> [String; 3] {
        let mut texts = [
            format!("# GraphemeBreakProperty-{version}.txt\n"),
            format!("# emoji-data.txt\n# Version: {emoji}\n"),
            format!("# DerivedCoreProperties-{version}.txt\n"),
        ];
        for (text, lines) in texts.iter_mut().zip(lines) {
            text.push_str(lines);
        }
        texts
    }

    /// Verifies: REQ-OUT-4. Technique: decision-table (every value of
    /// `Grapheme_Cluster_Break`, every value of `InCB`, a pictograph, two
    /// lines alike side by side, ranges alike apart by one code point, and
    /// lines of other properties). Oracle: specification (the
    /// table as `grapheme_generated` documents it).
    #[test]
    fn each_grapheme_property_is_written_as_its_variant_by_ranges_alike() {
        let texts = grapheme_texts(
            "18.0.0",
            "18.0",
            [
                "0000..0009 ; Control\n000A ; LF\n000B..000C ; Control\n000D ; CR\n\
                 0300..036F ; Extend\n0600 ; Prepend\n0903 ; SpacingMark\n1100 ; L\n1101 ; L\n\
                 1160 ; V\n11A8 ; T\n200D ; ZWJ\nAC00 ; LV\nAC01 ; LVT\n\
                 1F1E6..1F1FF ; Regional_Indicator\n",
                "00A9 ; Extended_Pictographic\n1F600..1F64F ; Extended_Pictographic\n\
                 1F600 ; Emoji_Presentation\n",
                "0300..034E ; InCB; Extend\n0350..036F ; InCB; Extend\n094D ; InCB; Linker\n\
                 0915 ; InCB; Consonant\n200D ; InCB; Extend\n0041 ; Alphabetic\n",
            ],
        );
        let table = grapheme_generated(texts.each_ref().map(String::as_str)).expect("it generates");
        assert!(
            table.contains("pub(super) const VERSION: &str = \"18.0.0\";"),
            "{table}"
        );
        // Each table's rows, in the order the file holds the tables.
        let rows: Vec<Vec<&str>> = table
            .split("pub(super) static ")
            .skip(1)
            .map(|rows| {
                rows.lines()
                    .filter(|line| line.starts_with("    ("))
                    .map(str::trim)
                    .collect()
            })
            .collect();
        assert_eq!(
            rows,
            [
                vec![
                    r"('\u{0}', '\u{9}', Cluster::Control),",
                    r"('\u{a}', '\u{a}', Cluster::Lf),",
                    r"('\u{b}', '\u{c}', Cluster::Control),",
                    r"('\u{d}', '\u{d}', Cluster::Cr),",
                    r"('\u{300}', '\u{36f}', Cluster::Extend),",
                    r"('\u{600}', '\u{600}', Cluster::Prepend),",
                    r"('\u{903}', '\u{903}', Cluster::SpacingMark),",
                    r"('\u{1100}', '\u{1101}', Cluster::L),",
                    r"('\u{1160}', '\u{1160}', Cluster::V),",
                    r"('\u{11a8}', '\u{11a8}', Cluster::T),",
                    r"('\u{200d}', '\u{200d}', Cluster::Zwj),",
                    r"('\u{ac00}', '\u{ac00}', Cluster::Lv),",
                    r"('\u{ac01}', '\u{ac01}', Cluster::Lvt),",
                    r"('\u{1f1e6}', '\u{1f1ff}', Cluster::RegionalIndicator),",
                ],
                vec![
                    r"('\u{300}', '\u{34e}', Conjunct::Extend),",
                    r"('\u{350}', '\u{36f}', Conjunct::Extend),",
                    r"('\u{915}', '\u{915}', Conjunct::Consonant),",
                    r"('\u{94d}', '\u{94d}', Conjunct::Linker),",
                    r"('\u{200d}', '\u{200d}', Conjunct::Extend),",
                ],
                vec![r"('\u{a9}', '\u{a9}'),", r"('\u{1f600}', '\u{1f64f}'),"],
            ]
        );
        for size in [
            "CLUSTERS: [(char, char, Cluster); 14] = [",
            "CONJUNCTS: [(char, char, Conjunct); 5] = [",
            "PICTOGRAPHS: [(char, char); 2] = [",
        ] {
            assert!(table.contains(size), "{size} in {table}");
        }
    }

    /// Verifies: REQ-OUT-4. Technique: partition (a value of each property
    /// the rules do not name, an `InCB` line without its value, files of two
    /// versions, a file that does not read). Oracle: specification.
    #[test]
    fn a_grapheme_value_no_rule_names_and_files_of_two_versions_are_refused() {
        let refused = |lines: [&str; 3]| {
            let texts = grapheme_texts("18.0.0", "18.0", lines);
            grapheme_generated(texts.each_ref().map(String::as_str))
        };
        assert_eq!(
            refused(["0041 ; Glue\n", "", ""]),
            Err(Error::Unknown {
                file: "GraphemeBreakProperty.txt",
                property: "Grapheme_Cluster_Break",
                value: "Glue".to_owned(),
            })
        );
        for (line, value) in [("094D ; InCB; Joiner\n", "Joiner"), ("094D ; InCB\n", "")] {
            assert_eq!(
                refused(["", "", line]),
                Err(Error::Unknown {
                    file: "DerivedCoreProperties.txt",
                    property: "InCB",
                    value: value.to_owned(),
                }),
                "{line}"
            );
        }
        let said = refused(["", "", "094D ; InCB\n"]).map_err(|error| atomos_error::said(&error));
        assert!(
            said.as_ref()
                .is_err_and(|said| said.contains("Unicode Standard Annex #29")),
            "{said:?}"
        );
        let mut texts = grapheme_texts("18.0.0", "18.0", ["", "", ""]);
        texts[2] = "# DerivedCoreProperties-17.0.0.txt\n".to_owned();
        assert_eq!(
            grapheme_generated(texts.each_ref().map(String::as_str)),
            Err(Error::Versions {
                file: "DerivedCoreProperties.txt",
                version: "17.0.0".to_owned(),
                first: "GraphemeBreakProperty.txt",
                expected: "18.0.0".to_owned(),
            })
        );
        assert!(matches!(
            refused(["zz ; L\n", "", ""]),
            Err(Error::Unread {
                file: "GraphemeBreakProperty.txt",
                ..
            })
        ));
    }

    /// Verifies: REQ-OUT-4. Technique: state-transition (a tree without the
    /// file and table of grapheme clusters, the file without its table, both,
    /// a file both tables are made of missing). Oracle: specification (the
    /// rule as the module documents it; a missing file found once).
    #[test]
    fn a_table_of_grapheme_clusters_is_held_where_the_tree_holds_its_file() {
        let small = |breaks: bool, grapheme_table: bool, emoji: bool| {
            let mut tree = Tree::new();
            for (path, text) in SMALL {
                if emoji || !path.ends_with("emoji-data.txt") {
                    tree.insert(path, text);
                }
            }
            tree.insert(TABLE, SMALL_TABLE);
            if breaks {
                tree.insert(SMALL_BREAKS.0, SMALL_BREAKS.1);
            }
            if grapheme_table {
                tree.insert(GRAPHEME_TABLE, SMALL_GRAPHEME_TABLE);
            }
            check(&tree)
                .into_iter()
                .map(|finding| finding.path)
                .collect::<Vec<String>>()
        };
        assert_eq!(small(false, false, true), Vec::<String>::new());
        assert_eq!(small(true, false, true), [GRAPHEME_TABLE]);
        assert_eq!(small(true, true, true), Vec::<String>::new());
        assert_eq!(
            small(true, true, false),
            [format!("{DIRECTORY}emoji-data.txt")]
        );
        let texts = SMALL.map(|(_, text)| text);
        assert_eq!(
            grapheme_generated([SMALL_BREAKS.1, texts[2], texts[4]]).as_deref(),
            Ok(SMALL_GRAPHEME_TABLE)
        );
    }
}
