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
//! In the same file, each character's width class, whether a terminal that
//! is not atomos's may draw it otherwise: private use for a
//! character of one column of General Category `Co`, ambiguous for any
//! other of one column of East Asian Width `A`, emoji presentation for one
//! of two of `Emoji_Presentation`, and settled for every other -- in a
//! table beside the columns' rather than in it, so that the columns' search
//! stays as short as it was (`atomos-terminal-text`'s `width_class`).
//!
//! Beside them, the emoji of text presentation -- `Emoji`, one column -- that
//! VARIATION SELECTOR-16 widens. `cargo xtask format` writes the table;
//! the rule fails a table that is not what the files make, and files that
//! do not read.
//!
//! The same database makes the second table, [`properties`]: every
//! property of Unicode the text stack reads, the reference `atomos-text`'s
//! tests hold the libraries' own data to (decision 0205's one version).
//! And it makes the tables of Unicode other crates hold, [`tables`]:
//! atomos-matching's folding, atomos-jinja's of what Python says of a
//! character and of its titlecase, and the Text Editor's word classes
//! (roadmap M0.173). One
//! generator, one rule: the rule fails each alike.

pub(crate) mod libraries;
pub mod properties;
pub mod tables;

use std::fmt::Write as _;

use crate::{Case, Class, Finding, Reach, Reads, Rule, Set, Tree};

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

/// On what ground a terminal that is not atomos's may draw a character in
/// other columns than the table gives it: the classes of
/// `atomos-terminal-text`'s `WidthClass` but the settled one, which the
/// table leaves unwritten, each written by its name there
/// ([`Doubt::word`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Doubt {
    /// East Asian Width `A`, one column: two where a terminal draws East
    /// Asian Width's ambiguous characters wide.
    Ambiguous,
    /// General Category `Co`, one column: as many as its font draws.
    PrivateUse,
    /// `Emoji_Presentation`, two columns: one where a terminal draws the
    /// emoji as text.
    EmojiPresentation,
}

impl Doubt {
    /// The class as the table writes it: its variant of
    /// `atomos-terminal-text`'s type.
    fn word(self) -> &'static str {
        match self {
            Self::Ambiguous => "WidthClass::Ambiguous",
            Self::PrivateUse => "WidthClass::PrivateUse",
            Self::EmojiPresentation => "WidthClass::EmojiPresentation",
        }
    }
}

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
    /// The fields after it, as the line writes them between the value's
    /// semicolon and its comment: `o` of `BidiBrackets.txt`'s
    /// `0028; 0029; o`, and empty where the line has none.
    pub rest: &'a str,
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
    /// A name of a value holds a tab or a line break, which would split the
    /// table's line it is written in.
    #[error(
        "line {line} names a value {value:?}, of a tab or a line break, which no line of the table holds"
    )]
    Unwritable {
        /// The line of `PropertyValueAliases.txt`.
        line: usize,
        /// The value.
        value: String,
    },
    /// A value is none of the names `PropertyValueAliases.txt` gives the
    /// property's values.
    #[error("{file} gives {property} the value {value}, which PropertyValueAliases.txt names not")]
    Unaliased {
        /// The file.
        file: &'static str,
        /// The property, by its short name.
        property: &'static str,
        /// The value.
        value: String,
    },
    /// A value that should be a code point, or `<none>`, is not.
    #[error("{file} gives {property} the value {value}, which is no code point")]
    Uncoded {
        /// The file.
        file: &'static str,
        /// The property, by its short name.
        property: &'static str,
        /// The value.
        value: String,
    },
    /// A code point neither a line nor a default gives a value.
    #[error("{file} gives U+{code:04X} no value: no line names it, and no @missing line")]
    Uncovered {
        /// The file.
        file: &'static str,
        /// The code point.
        code: usize,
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
    /// A generator is given another number of texts than it has files.
    #[error("the generator takes the texts of {expected} files, and was given {given}")]
    Files {
        /// Its files' number.
        expected: usize,
        /// The texts'.
        given: usize,
    },
    /// A file names a version that is not three numbers, which a table
    /// writes as its major, minor and update version.
    #[error("{file} names the version {version}, not three numbers: its major, minor and update")]
    Unnumbered {
        /// The file.
        file: &'static str,
        /// The version it names.
        version: String,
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
        let data = line.split_once('#').map_or(line, |(data, _)| data).trim();
        if !data.is_empty() {
            entries.push(entry(data, index + 1)?);
        }
    }
    Ok(Database { version, entries })
}

/// The defaults a file of the database states (UAX #44, section 4.2.10):
/// each comment line `# @missing: <first>..<last>; <value> [; ...]`, read as
/// a line of data, its own comment aside, in the file's order -- a later
/// one taking the code points it names from an earlier one.
///
/// # Errors
///
/// A default that is no range, a semicolon and a value, or whose range runs
/// backwards or past U+10FFFF.
pub fn missing(text: &str) -> Result<Vec<Entry<'_>>, Error> {
    text.lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let data = line.strip_prefix(MISSING)?;
            let data = data.split_once('#').map_or(data, |(data, _)| data);
            Some(entry(data.trim(), index + 1))
        })
        .collect()
}

/// The comment that opens a line of a default.
const MISSING: &str = "# @missing:";

/// A line's data, its comment taken off, read: line `number`.
fn entry(data: &str, number: usize) -> Result<Entry<'_>, Error> {
    let (range, fields) = data.split_once(';').unwrap_or((data, ""));
    let (value, rest) = fields.split_once(';').unwrap_or((fields, ""));
    let (range, value) = (range.trim(), value.trim());
    if value.is_empty() {
        return Err(Error::Malformed { line: number });
    }
    let (first, last) = range.split_once("..").unwrap_or((range, range));
    let (Some(first), Some(last)) = (code_point(first), code_point(last)) else {
        return Err(Error::Malformed { line: number });
    };
    if first > last || last > LAST {
        return Err(Error::Range { line: number });
    }
    Ok(Entry {
        first,
        last,
        value,
        rest: rest.trim(),
    })
}

/// The file `file` as the tree holds it, made from `published`, its text as
/// Unicode publishes it: as it is, but for a file of [`STRIPPED`], each of
/// whose lines that holds data loses its comment and the white space before
/// it -- a line of comment alone, and an empty one, kept. Deterministic, so
/// that the file held is the published one's by its digest
/// (`cargo xtask build unicode`), and what the table is made of, the data, is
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

/// The licence the table at `table` -- a path from the repository's root,
/// [`TABLE`] or one of [`tables::TABLES`] -- carries in `tree`, as
/// C-LICENCE-2 holds its header: its crate's, as the manifests publish it,
/// the workspace's where no member holds the table; where the tree has no
/// workspace manifest to say either -- and C-LICENCE-2 judges none of its
/// files --, the one the table's own header names.
///
/// # Errors
///
/// [`Error::Unlicensed`]: no manifest says it, and the tree holds no table
/// whose header names one.
pub fn licence(tree: &Tree, table: &str) -> Result<String, Error> {
    let workspace = crate::workspace::read(tree);
    let published = workspace
        .holding(table)
        .and_then(|member| workspace.licence(member))
        .or_else(|| workspace.general_licence());
    if let Some(licence) = published {
        return Ok(licence.to_owned());
    }
    tree.file(table)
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
    versions(FILES.into_iter().zip(&databases))?;
    let version = databases[0].version;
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
    let mut private = vec![false; CODE_POINTS];
    let mut ambiguous = vec![false; CODE_POINTS];
    let mut presentation = vec![false; CODE_POINTS];
    flag(categories, &["Co"], &mut private);
    flag(east_asian, &["A"], &mut ambiguous);
    flag(emoji, &["Emoji_Presentation"], &mut presentation);
    // A format character takes none where it is default ignorable; an emoji
    // is of text presentation where it takes one. A character's columns are
    // in doubt only where they rest on its private use, its ambiguous width
    // or its emoji presentation: a mark East Asian Width calls ambiguous
    // draws on its base either way.
    let mut classes = Vec::with_capacity(CODE_POINTS);
    for (code, columns) in columns.iter_mut().enumerate() {
        if format[code] && ignorable[code] {
            *columns = 0;
        }
        text_emoji[code] &= *columns == 1;
        let class = match *columns {
            1 if private[code] => Some(Doubt::PrivateUse),
            1 if ambiguous[code] => Some(Doubt::Ambiguous),
            2 if presentation[code] => Some(Doubt::EmojiPresentation),
            _ => None,
        };
        classes.push(class);
    }
    Ok(written(version, &columns, &classes, &text_emoji, licence))
}

/// The version of Unicode the `files`, each by its name, are of: the first
/// one's, which every other names too -- a version without an update,
/// `18.0`, agreeing with each of its updates.
///
/// # Errors
///
/// A file of another version than the first.
fn versions<'a, 'b>(
    files: impl IntoIterator<Item = (&'static str, &'b Database<'a>)>,
) -> Result<&'a str, Error>
where
    'a: 'b,
{
    let mut first: Option<(&'static str, &'a str)> = None;
    for (file, database) in files {
        let Some((first_file, version)) = first else {
            first = Some((file, database.version));
            continue;
        };
        let agrees = database.version == version
            || version
                .strip_prefix(database.version)
                .is_some_and(|update| update.starts_with('.'));
        if !agrees {
            return Err(Error::Versions {
                file,
                version: database.version.to_owned(),
                first: first_file,
                expected: version.to_owned(),
            });
        }
    }
    Ok(first.map_or("", |(_, version)| version))
}

/// Every run of consecutive code points of one value in `values`, each
/// code point's value or none where it is left out, as the first and last
/// of each run and the value.
fn runs<T: Copy + PartialEq>(
    values: impl IntoIterator<Item = Option<T>>,
) -> Vec<(usize, usize, T)> {
    let mut runs: Vec<(usize, usize, T)> = Vec::new();
    for (code, value) in values.into_iter().enumerate() {
        let Some(value) = value else {
            continue;
        };
        match runs.last_mut() {
            Some((_, last, held)) if *last + 1 == code && *held == value => *last = code,
            _ => runs.push((code, code, value)),
        }
    }
    runs
}

/// The table's text, of each code point's `columns`, the ground its
/// columns are in doubt on in `classes` (none where they are settled) and
/// its emoji of text presentation in `text_emoji`, its header saying
/// `licence`, its crate's; the database's data in it is Unicode-3.0, as
/// the crate's `ATTRIBUTION.md` says.
fn written(
    version: &str,
    columns: &[u8],
    classes: &[Option<Doubt>],
    text_emoji: &[bool],
    licence: &str,
) -> String {
    let ranges = runs(
        columns
            .iter()
            .map(|&columns| (columns != 1).then_some(columns)),
    );
    let emoji = runs(text_emoji.iter().map(|&emoji| emoji.then_some(())));
    let doubted = runs(classes.iter().copied());
    let mut out = String::new();
    let _ = write!(
        out,
        "{NOTICE}{licence}\n\n\
         //! The columns of every character that takes none or two, and the\n\
         //! width class of every character whose columns are in doubt, made\n\
         //! from the Unicode Character Database {version}'s files in\n\
         //! `data/character-database/` by `cargo xtask format`\n\
         //! (`atomos_conformance::character_database`), which the lint stage\n\
         //! holds it to byte for byte: never edited by hand.\n\n\
         use super::WidthClass;\n\n\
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
    for (first, last, ()) in &emoji {
        let _ = writeln!(out, "    ('\\u{{{first:x}}}', '\\u{{{last:x}}}'),");
    }
    let _ = write!(
        out,
        "];\n\n\
         /// Every range of characters whose columns are in doubt, in order\n\
         /// and apart: its first, its last and its width class. Every other\n\
         /// character is settled. Apart from `RANGES`, whose search it would\n\
         /// lengthen.\n\
         pub(super) static CLASSES: [(char, char, WidthClass); {}] = [\n",
        doubted.len()
    );
    for (first, last, doubt) in &doubted {
        let _ = writeln!(
            out,
            "    ('\\u{{{first:x}}}', '\\u{{{last:x}}}', {}),",
            doubt.word()
        );
    }
    out.push_str("];\n");
    out
}

/// Every file of the database and the tables.
const PLACES: &[&str] = &[
    DIRECTORY,
    TABLE,
    properties::TABLE,
    tables::folding::TABLE.path,
    tables::python::TABLE.path,
    tables::titlecase::TABLE.path,
    tables::words::TABLE.path,
];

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

/// The texts of `files` in [`DIRECTORY`], in their order, or the finding
/// that one is missing or no text.
fn texts<'a, const N: usize>(
    tree: &'a Tree,
    files: [&'static str; N],
) -> Result<[&'a str; N], Finding> {
    let mut texts = [""; N];
    for (text, read) in texts.iter_mut().zip(texts_of(tree, &files)?) {
        *text = read;
    }
    Ok(texts)
}

/// The texts of `files` in [`DIRECTORY`], in their order, or the finding
/// that one is missing or no text.
fn texts_of<'a>(tree: &'a Tree, files: &[&'static str]) -> Result<Vec<&'a str>, Finding> {
    let mut texts = vec![""; files.len()];
    for (text, &file) in texts.iter_mut().zip(files) {
        let path = format!("{DIRECTORY}{file}");
        match tree.file(&path).map(std::str::from_utf8) {
            Some(Ok(read)) => *text = read,
            Some(Err(_)) => return Err(finding(&path, Error::Unreadable { file }.to_string())),
            None => {
                return Err(finding(
                    &path,
                    "a table's file of the Unicode Character Database is missing: put Unicode's \
                     file of the version the others are of here"
                        .to_owned(),
                ));
            }
        }
    }
    Ok(texts)
}

/// Each table is what the files make, byte for byte, and the files read.
fn check(tree: &Tree) -> Vec<Finding> {
    // A tree that holds none of it is the driver's to fail: a rule that
    // reads nothing is no pass.
    if tree.under(PLACES).next().is_none() {
        return Vec::new();
    }
    let mut findings = Vec::new();
    match texts(tree, FILES) {
        Err(missing) => findings.push(missing),
        // The table carries its crate's licence (C-LICENCE-2).
        Ok(texts) => match licence(tree, TABLE).and_then(|licence| generated_under(texts, &licence))
        {
            Err(Error::Unlicensed) => findings.push(finding(TABLE, Error::Unlicensed.to_string())),
            Err(error) => findings.push(finding(DIRECTORY, error.to_string())),
            Ok(table) if tree.file(TABLE) == Some(table.as_bytes()) => {}
            Ok(_) => findings.push(finding(
                TABLE,
                "the table is not what the Unicode Character Database's files beside it make: run \
                 cargo xtask format, and change the files or the generator, never the table"
                    .to_owned(),
            )),
        },
    }
    if properties::held(|path| tree.file(path).is_some()) {
        match texts(tree, properties::FILES).map(properties::generated) {
            Err(missing) => findings.push(missing),
            Ok(Err(error)) => findings.push(finding(DIRECTORY, error.to_string())),
            Ok(Ok(table)) if tree.file(properties::TABLE) == Some(table.as_bytes()) => {}
            Ok(Ok(_)) => findings.push(finding(
                properties::TABLE,
                "the properties' table is not what the Unicode Character Database's files make: \
                 run cargo xtask format, and change the files or the generator, never the table"
                    .to_owned(),
            )),
        }
    }
    for table in tables::TABLES {
        if table.held(|path| tree.file(path).is_some()) {
            findings.extend(made(tree, &table));
        }
    }
    findings
}

/// The finding that `table` is not what its files make in `tree`, under its
/// crate's licence, that it is missing, or that its files do not make one.
fn made(tree: &Tree, table: &tables::Table) -> Option<Finding> {
    let texts = match texts_of(tree, table.files) {
        Ok(texts) => texts,
        Err(missing) => return Some(missing),
    };
    if tree.file(table.path).is_none() {
        return Some(finding(
            table.path,
            "a table the Unicode Character Database's files make is missing: run cargo xtask format"
                .to_owned(),
        ));
    }
    match licence(tree, table.path).and_then(|licence| (table.generated)(&texts, &licence)) {
        Err(Error::Unlicensed) => Some(finding(table.path, Error::Unlicensed.to_string())),
        Err(error) => Some(finding(DIRECTORY, error.to_string())),
        Ok(made) if tree.file(table.path) == Some(made.as_bytes()) => None,
        Ok(_) => Some(finding(
            table.path,
            "the table is not what the Unicode Character Database's files make: run cargo xtask \
             fix, and change the files or the generator, never the table"
                .to_owned(),
        )),
    }
}

/// A small database: its five files, in [`DIRECTORY`], with a control, a
/// mark, two wide characters, an emoji of text presentation and a conjunct
/// linker.
const SMALL: [(&str, &str); 5] = [
    (
        "crates/atomos-terminal-text/data/character-database/DerivedGeneralCategory.txt",
        "# DerivedGeneralCategory-17.0.0.txt\n# @missing: 0000..10FFFF; Cn\n\
         0000..001F ; Cc # controls\n0300 ; Mn\n",
    ),
    (
        "crates/atomos-terminal-text/data/character-database/EastAsianWidth.txt",
        "# EastAsianWidth-17.0.0.txt\n# @missing: 0000..10FFFF; N\n4E00..4E01 ; W # wide\n",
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
        "# DerivedCoreProperties-17.0.0.txt\n# @missing: 0000..10FFFF; InCB; None\n\
         00AD ; Default_Ignorable_Code_Point\n094D ; InCB; Linker\n0041 ; XID_Start\n\
         0041 ; XID_Continue\n0300 ; XID_Continue\n",
    ),
];

/// The table [`SMALL`] makes.
const SMALL_TABLE: &str = "// SPDX-License-Identifier: MIT OR Apache-2.0\n\
     \n\
     //! The columns of every character that takes none or two, and the\n\
     //! width class of every character whose columns are in doubt, made\n\
     //! from the Unicode Character Database 17.0.0's files in\n\
     //! `data/character-database/` by `cargo xtask format`\n\
     //! (`atomos_conformance::character_database`), which the lint stage\n\
     //! holds it to byte for byte: never edited by hand.\n\
     \n\
     use super::WidthClass;\n\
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
     ];\n\
     \n\
     /// Every range of characters whose columns are in doubt, in order\n\
     /// and apart: its first, its last and its width class. Every other\n\
     /// character is settled. Apart from `RANGES`, whose search it would\n\
     /// lengthen.\n\
     pub(super) static CLASSES: [(char, char, WidthClass); 0] = [\n\
     ];\n";

/// The files [`properties::FILES`] names but [`SMALL`]'s, of a small
/// database: brackets, a mirror, a default of the bidirectional classes a
/// later one overrides, a joining causer, a script's extensions, a line
/// break's opening and closing, a vertical orientation, a mark's combining
/// class, the normal forms of a composed letter, a bracket canonically
/// equivalent to another and a space only compatibly so -- a line of
/// another part of their file passed over -- and the aliases of their
/// values, with a default the conjunct linkers' file overrides.
const SMALL_PROPERTIES: [(&str, &str); 16] = [
    (
        "crates/atomos-terminal-text/data/character-database/BidiBrackets.txt",
        "# BidiBrackets-17.0.0.txt\n0028; 0029; o # LEFT PARENTHESIS\n0029; 0028; c\n",
    ),
    (
        "crates/atomos-terminal-text/data/character-database/BidiMirroring.txt",
        "# BidiMirroring-17.0.0.txt\n# @missing: 0000..10FFFF; <none>\n0028; 0029\n0029; 0028\n",
    ),
    (
        "crates/atomos-terminal-text/data/character-database/DerivedBidiClass.txt",
        "# DerivedBidiClass-17.0.0.txt\n# @missing: 0000..10FFFF; Left_To_Right\n\
         # @missing: 0590..05FF; Right_To_Left\n0028..0029 ; ON\n",
    ),
    (
        "crates/atomos-terminal-text/data/character-database/DerivedCombiningClass.txt",
        "# DerivedCombiningClass-17.0.0.txt\n# @missing: 0000..10FFFF; Not_Reordered\n0300 ; 230\n",
    ),
    (
        "crates/atomos-terminal-text/data/character-database/DerivedJoiningGroup.txt",
        "# DerivedJoiningGroup-17.0.0.txt\n# @missing: 0000..10FFFF; No_Joining_Group\n",
    ),
    (
        "crates/atomos-terminal-text/data/character-database/DerivedJoiningType.txt",
        "# DerivedJoiningType-17.0.0.txt\n# @missing: 0000..10FFFF; Non_Joining\n0640 ; C\n",
    ),
    (
        "crates/atomos-terminal-text/data/character-database/GraphemeBreakProperty.txt",
        "# GraphemeBreakProperty-17.0.0.txt\n# @missing: 0000..10FFFF; Other\n000D ; CR\n",
    ),
    (
        "crates/atomos-terminal-text/data/character-database/IndicSyllabicCategory.txt",
        "# IndicSyllabicCategory-17.0.0.txt\n# @missing: 0000..10FFFF; Other\n",
    ),
    (
        "crates/atomos-terminal-text/data/character-database/LineBreak.txt",
        "# LineBreak-17.0.0.txt\n# @missing: 0000..10FFFF; XX\n0028 ; OP\n0029 ; CP\n",
    ),
    (
        "crates/atomos-terminal-text/data/character-database/NormalizationTest.txt",
        "# NormalizationTest-17.0.0.txt\n@Part0 # Specific cases\n\
         0041 0300;00C0;0041 0300;00C0;0041 0300;\n@Part1 # Character by character test\n\
         00C0;00C0;0041 0300;00C0;0041 0300; # LATIN CAPITAL LETTER A WITH GRAVE\n\
         00A0;00A0;00A0;0020;0020;\n2329;3008;3008;3008;3008;\n",
    ),
    (
        "crates/atomos-terminal-text/data/character-database/PropertyValueAliases.txt",
        "# PropertyValueAliases-17.0.0.txt\n\
         # @missing: 0000..10FFFF; Bidi_Paired_Bracket; <none>\n\
         # @missing: 0000..10FFFF; Bidi_Paired_Bracket_Type; n\n\
         # @missing: 0000..10FFFF; Indic_Conjunct_Break; Linker\n\
         bc ; L ; Left_To_Right\nbc ; ON ; Other_Neutral\nbc ; R ; Right_To_Left\n\
         bpt; c ; Close\nbpt; n ; None\nbpt; o ; Open\nccc; 0; NR ; Not_Reordered\n\
         ccc; 230; A ; Above\n\
         ea ; N ; Neutral\nea ; W ; Wide\ngc ; Cc ; Control\ngc ; Cn ; Unassigned\n\
         gc ; Mn ; Nonspacing_Mark\nGCB; CR ; CR\nGCB; XX ; Other\n\
         InCB; Linker ; Linker\nInCB; None ; None\nInSC; Other ; Other\njg ; No_Joining_Group ; No_Joining_Group\n\
         jt ; C ; Join_Causing\njt ; U ; Non_Joining\nlb ; CP ; Close_Parenthesis\n\
         lb ; OP ; Open_Punctuation\nlb ; XX ; Unknown\nSB ; XX ; Other\n\
         sc ; Arab ; Arabic\nsc ; Latn ; Latin\nsc ; Syrc ; Syriac\nsc ; Zyyy ; Common\n\
         sc ; Zzzz ; Unknown\nvo ; R ; Rotated\nvo ; U ; Upright\nWB ; XX ; Other\n",
    ),
    (
        "crates/atomos-terminal-text/data/character-database/ScriptExtensions.txt",
        "# ScriptExtensions-17.0.0.txt\n# @missing: 0000..10FFFF; <script>\n0640 ; Arab Syrc\n",
    ),
    (
        "crates/atomos-terminal-text/data/character-database/Scripts.txt",
        "# Scripts-17.0.0.txt\n# @missing: 0000..10FFFF; Unknown\n0000..0040 ; Common\n\
         0041 ; Latin\n",
    ),
    (
        "crates/atomos-terminal-text/data/character-database/SentenceBreakProperty.txt",
        "# SentenceBreakProperty-17.0.0.txt\n# @missing: 0000..10FFFF; Other\n",
    ),
    (
        "crates/atomos-terminal-text/data/character-database/VerticalOrientation.txt",
        "# VerticalOrientation-17.0.0.txt\n# @missing: 0000..10FFFF; R\n4E00..4E01 ; U\n",
    ),
    (
        "crates/atomos-terminal-text/data/character-database/WordBreakProperty.txt",
        "# WordBreakProperty-17.0.0.txt\n# @missing: 0000..10FFFF; Other\n",
    ),
];

/// The properties' table [`SMALL`] and [`SMALL_PROPERTIES`] make.
const SMALL_PROPERTIES_TABLE: &str = "# @generated by `cargo xtask format` \
     (atomos_conformance::character_database) from the\n\
     # Unicode Character Database 17.0.0's files atomos-terminal-text holds, derived from them\n\
     # under the Unicode License v3 (ATTRIBUTION.md): never edited by hand.\n\
     #\n\
     # Every property of Unicode atomos's text stack reads, of every code point: a line for\n\
     # each run of code points of one value -- the property's short name, where the run\n\
     # begins and its value -- each lasting to the next line of its property, the last to\n\
     # U+10FFFF. A value is its short name in PropertyValueAliases.txt; Script_Extensions'\n\
     # its scripts' apart by spaces; Bidi_Paired_Bracket's and Bidi_Mirroring_Glyph's a code\n\
     # point or <none>; a binary property's Y or N; a combining class its number. NFC and NFD\n\
     # are NormalizationTest.txt's first part: a character's normal forms C and D, its code\n\
     # points apart by spaces, or <same> where the form is the character itself.\n\
     version\t17.0.0\n\
     gc\t0000\tCc\ngc\t0020\tCn\ngc\t0300\tMn\ngc\t0301\tCn\n\
     sc\t0000\tZyyy\nsc\t0041\tLatn\nsc\t0042\tZzzz\n\
     scx\t0000\tZyyy\nscx\t0041\tLatn\nscx\t0042\tZzzz\nscx\t0640\tArab Syrc\nscx\t0641\tZzzz\n\
     lb\t0000\tXX\nlb\t0028\tOP\nlb\t0029\tCP\nlb\t002A\tXX\n\
     GCB\t0000\tXX\nGCB\t000D\tCR\nGCB\t000E\tXX\n\
     InCB\t0000\tNone\nInCB\t094D\tLinker\nInCB\t094E\tNone\n\
     WB\t0000\tXX\n\
     SB\t0000\tXX\n\
     ea\t0000\tN\nea\t4E00\tW\nea\t4E02\tN\n\
     bc\t0000\tL\nbc\t0028\tON\nbc\t002A\tL\nbc\t0590\tR\nbc\t0600\tL\n\
     bpb\t0000\t<none>\nbpb\t0028\t0029\nbpb\t0029\t0028\nbpb\t002A\t<none>\n\
     bpt\t0000\tn\nbpt\t0028\to\nbpt\t0029\tc\nbpt\t002A\tn\n\
     bmg\t0000\t<none>\nbmg\t0028\t0029\nbmg\t0029\t0028\nbmg\t002A\t<none>\n\
     jt\t0000\tU\njt\t0640\tC\njt\t0641\tU\n\
     jg\t0000\tNo_Joining_Group\n\
     InSC\t0000\tOther\n\
     vo\t0000\tR\nvo\t4E00\tU\nvo\t4E02\tR\n\
     ccc\t0000\t0\nccc\t0300\t230\nccc\t0301\t0\n\
     NFD\t0000\t<same>\nNFD\t00C0\t0041 0300\nNFD\t00C1\t<same>\nNFD\t2329\t3008\n\
     NFD\t232A\t<same>\n\
     NFC\t0000\t<same>\nNFC\t2329\t3008\nNFC\t232A\t<same>\n\
     Emoji\t0000\tN\nEmoji\t2764\tY\nEmoji\t2765\tN\n\
     EPres\t0000\tN\nEMod\t0000\tN\nEBase\t0000\tN\nEComp\t0000\tN\nExtPict\t0000\tN\n\
     XIDS\t0000\tN\nXIDS\t0041\tY\nXIDS\t0042\tN\n\
     XIDC\t0000\tN\nXIDC\t0041\tY\nXIDC\t0042\tN\nXIDC\t0300\tY\nXIDC\t0301\tN\n";

/// The files of `first` then those of `second`, as one tree's: `N` their
/// number, which the compiler holds to it.
const fn joined<const N: usize>(
    first: &[(&'static str, &'static str)],
    second: &[(&'static str, &'static str)],
) -> [(&'static str, &'static str); N] {
    let mut files = [("", ""); N];
    let mut at = 0;
    while at < first.len() {
        files[at] = first[at];
        at += 1;
    }
    while at < N {
        files[at] = second[at - first.len()];
        at += 1;
    }
    files
}

/// The small database whole: [`SMALL`]'s files and [`SMALL_PROPERTIES`]'.
const SMALL_DATABASE: [(&str, &str); 21] = joined(&SMALL, &SMALL_PROPERTIES);

/// A small `CaseFolding.txt`, of [`SMALL`]'s version: a capital's
/// folding.
const SMALL_CASE_FOLDING: (&str, &str) = (
    "crates/atomos-terminal-text/data/character-database/CaseFolding.txt",
    "# CaseFolding-17.0.0.txt
0041; C; 0061; # A
",
);

/// The folding table [`SMALL`] and [`SMALL_CASE_FOLDING`] make.
const SMALL_FOLDING_TABLE: &str = "// SPDX-License-Identifier: Apache-2.0\n\
     // @generated by `cargo xtask format` (atomos_conformance::character_database) from\n\
     // Unicode's CaseFolding.txt and DerivedCoreProperties.txt (ci/generated.tsv).\n\
     \n\
     //! Unicode's full case folding (statuses C and F of the Unicode Character\n\
     //! Database's `CaseFolding.txt`) and its property\n\
     //! `Default_Ignorable_Code_Point` (`DerivedCoreProperties.txt`) of Unicode\n\
     //! 17.0.0, the version `unicode-normalization`'s decompositions and\n\
     //! combining classes are of. Made from those files as atomos-terminal-text\n\
     //! holds them (`data/character-database/`, each to its SHA-256), by the\n\
     //! lint stage's generator, which holds the table to them byte for byte:\n\
     //! not by hand; derived from the Unicode Character Database under the\n\
     //! Unicode License v3 (ATTRIBUTION.md).\n\
     \n\
     /// The Unicode version of the tables.\n\
     pub(super) const VERSION: (u8, u8, u8) = (17, 0, 0);\n\
     \n\
     /// The code points of the property `Default_Ignorable_Code_Point`, as\n\
     /// runs of consecutive code points, the first and the last of each, in\n\
     /// order.\n\
     pub(super) const DEFAULT_IGNORABLE: &[(char, char)] = &[\n\
     \x20   ('\\u{00AD}', '\\u{00AD}'),\n\
     ];\n\
     \n\
     /// Each character whose full case folding differs from it, and its\n\
     /// folding, by code point.\n\
     pub(super) const CASE_FOLDING: &[(char, &str)] = &[\n\
     \x20   ('\\u{0041}', \"\\u{0061}\"),\n\
     ];\n";

/// The Text Editor's word classes [`SMALL`] makes.
const SMALL_WORDS_TABLE: &str = "// SPDX-License-Identifier: GPL-3.0-or-later\n\
     // @generated by `cargo xtask format` (atomos_conformance::character_database) from\n\
     // Unicode's DerivedGeneralCategory.txt (ci/generated.tsv).\n\
     \n\
     //! Which characters make words, by their General Category, of Unicode\n\
     //! 17.0.0, the tree's one version (decision 0205): a letter (`L`) or a\n\
     //! number (`N`), a mark (`M`) or a format character (`Cf`), as Pango's\n\
     //! word starts class them. Made from that file as atomos-terminal-text\n\
     //! holds it (`data/character-database/`, to its SHA-256), by the lint\n\
     //! stage's generator, which holds the table to it byte for byte: not by\n\
     //! hand; derived from the Unicode Character Database under the Unicode\n\
     //! License v3 (ATTRIBUTION.md).\n\
     \n\
     use super::Class;\n\
     \n\
     /// The characters of each class, as ranges of code points, in order; a\n\
     /// character in none is of no class, and ends a word.\n\
     pub(super) const CLASSES: &[(u32, u32, Class)] = &[\n\
     \x20   (0x00300, 0x00300, Class::Joining),\n\
     ];\n\
     \n\
     /// The separators, of the general categories `Zs`, `Zl` and `Zp`, as\n\
     /// runs of code points, in order: white space to Pango, beside the\n\
     /// four controls GLib's `g_unichar_isspace` names.\n\
     pub(super) const SEPARATORS: &[(u32, u32)] = &[\n\
     ];\n";

/// [`SMALL`]'s files, the width table and the tables of other crates they
/// and [`SMALL_CASE_FOLDING`] make: the folding table and the word classes.
const SMALL_OTHERS: [(&str, &str); 9] = joined(
    &SMALL,
    &[
        (TABLE, SMALL_TABLE),
        SMALL_CASE_FOLDING,
        (tables::folding::TABLE.path, SMALL_FOLDING_TABLE),
        (tables::words::TABLE.path, SMALL_WORDS_TABLE),
    ],
);

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    paragraph: "\u{a7}6b",
    holds: "the width table, the properties' table and every other crate's table of Unicode are \
            what the Unicode Character Database's files make of them, byte for byte",
    // Positive (decision 0279): the table is matched to what its generator
    // makes of the files the tree holds.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Text,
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
            name: "the properties' table edited by hand",
            files: &joined::<23>(
                &SMALL_DATABASE,
                &[
                    (TABLE, SMALL_TABLE),
                    (properties::TABLE, "# Edited by hand.\n"),
                ],
            ),
            links: &[],
        },
        Case {
            name: "a file of the properties' database that names a value no alias names",
            files: &{
                let mut files = joined::<23>(
                    &SMALL_DATABASE,
                    &[
                        (TABLE, SMALL_TABLE),
                        (properties::TABLE, SMALL_PROPERTIES_TABLE),
                    ],
                );
                files[SMALL.len() + 8] = (
                    "crates/atomos-terminal-text/data/character-database/LineBreak.txt",
                    "# LineBreak-17.0.0.txt\n# @missing: 0000..10FFFF; XX\n0028 ; QQ\n",
                );
                files
            },
            links: &[],
        },
        Case {
            name: "the properties' table missing",
            files: &joined::<22>(&SMALL_DATABASE, &[(TABLE, SMALL_TABLE)]),
            links: &[],
        },
        Case {
            name: "a table of another crate edited by hand",
            files: &{
                let mut files = SMALL_OTHERS;
                files[8].1 = "// SPDX-License-Identifier: GPL-3.0-or-later
// Edited by hand.
";
                files
            },
            links: &[],
        },
        Case {
            name: "a table of another crate without the file only it is made from",
            files: &{
                let mut files = SMALL_OTHERS;
                // The case folding's file gone: the words' table stands
                // in its place.
                files[6] = files[8];
                files
            },
            links: &[],
        },
        Case {
            name: "a table of another crate missing beside the file only it is made from",
            files: &{
                let mut files = SMALL_OTHERS;
                // The folding table gone: the words' table stands in its
                // place.
                files[7] = files[8];
                files
            },
            links: &[],
        },
        Case {
            name: "a table of another crate whose header says no licence",
            files: &{
                let mut files = SMALL_OTHERS;
                files[8].1 = "// Edited by hand.\n";
                files
            },
            links: &[],
        },
        Case {
            name: "a file only another crate's table is made from of another version",
            files: &{
                let mut files = SMALL_OTHERS;
                files[6].1 = "# CaseFolding-16.0.0.txt\n0041; C; 0061; # A\n";
                files
            },
            links: &[],
        },
        Case {
            name: "the properties' table without the files it is made from",
            files: &joined::<7>(
                &SMALL,
                &[
                    (TABLE, SMALL_TABLE),
                    (properties::TABLE, SMALL_PROPERTIES_TABLE),
                ],
            ),
            links: &[],
        },
    ],
    passers: &[
        Case {
            name: "the tables of other crates the files make",
            files: &SMALL_OTHERS,
            links: &[],
        },
        Case {
            name: "the width table the files make",
            files: &{
                let [general, width, emoji, hangul, core] = SMALL;
                [general, width, emoji, hangul, core, (TABLE, SMALL_TABLE)]
            },
            links: &[],
        },
        Case {
            name: "both tables the files make",
            files: &joined::<23>(
                &SMALL_DATABASE,
                &[
                    (TABLE, SMALL_TABLE),
                    (properties::TABLE, SMALL_PROPERTIES_TABLE),
                ],
            ),
            links: &[],
        },
    ],
};

#[cfg(test)]
mod tests {
    use super::{
        DIRECTORY, Entry, Error, MANIFEST, SMALL, SMALL_TABLE, TABLE, check, generated_under, held,
        joined, licence, missing, read,
    };
    use crate::Tree;

    /// Verifies: REQ-TEXT-1. Technique: partition (files of both trees, and
    /// of the second alone). Oracle: specification (the first's files, then
    /// the second's, each in its order).
    #[test]
    fn two_trees_files_join_the_first_s_then_the_second_s() {
        assert_eq!(
            joined::<3>(&[("a", "1")], &[("b", "2"), ("c", "3")]),
            [("a", "1"), ("b", "2"), ("c", "3")]
        );
        assert_eq!(joined::<1>(&[], &[("b", "2")]), [("b", "2")]);
    }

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
            assert_eq!(licence(&tree, TABLE), Ok(said.to_owned()), "{case}");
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
        assert_eq!(
            licence(&unsaid, TABLE),
            Err(Error::Unlicensed),
            "nothing says one"
        );
        unsaid.insert(
            TABLE,
            generated_under(small, "MPL-2.0").expect("it generates"),
        );
        assert_eq!(
            licence(&unsaid, TABLE),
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
                    value: "Na",
                    rest: "",
                },
                Entry {
                    first: 0x4e00,
                    last: 0x9fff,
                    value: "W",
                    rest: "",
                },
                Entry {
                    first: 0x1_f600,
                    last: 0x1_f600,
                    value: "W",
                    rest: "extra",
                },
                Entry {
                    first: 0x10_ffff,
                    last: 0x10_ffff,
                    value: "N",
                    rest: "",
                },
            ]
        );
        assert_eq!(
            missing(
                "# EastAsianWidth-17.0.0.txt\n# @missing: 0000..10FFFF; N\n\
                 # @missing: 3400..4DBF; Wide # a block\n0020 ; Na\n"
            ),
            Ok(vec![
                Entry {
                    first: 0,
                    last: 0x10_ffff,
                    value: "N",
                    rest: "",
                },
                Entry {
                    first: 0x3400,
                    last: 0x4dbf,
                    value: "Wide",
                    rest: "",
                },
            ]),
            "the defaults, in their order, each without its comment"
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

    /// The table `texts` make, as its ranges' lines, its emoji's and its
    /// classes'.
    fn ranges(texts: &[String; 5]) -> (Vec<String>, Vec<String>, Vec<String>) {
        let table = generated_under(texts.each_ref().map(String::as_str), "Apache-2.0")
            .expect("it generates");
        let (ranges, rest) = table
            .split_once("pub(super) static TEXT_EMOJI")
            .expect("the emoji's table");
        let (emoji, classes) = rest
            .split_once("pub(super) static CLASSES")
            .expect("the classes' table");
        let lines = |text: &str| {
            text.lines()
                .filter(|line| line.starts_with("    ("))
                .map(str::trim)
                .map(str::to_owned)
                .collect()
        };
        (lines(ranges), lines(emoji), lines(classes))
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
        let (ranges, emoji, classes) = ranges(&texts);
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
        assert_eq!(
            classes,
            [r"('\u{1f1e6}', '\u{1f1e6}', WidthClass::EmojiPresentation),"],
            "the regional indicator's two columns rest on its emoji presentation"
        );
    }

    /// Verifies: REQ-OUT-4, REQ-OUT-9. Technique: decision-table (each
    /// class with the columns it rests on, each property met with other
    /// columns, and two classes side by side), boundary (a range of one
    /// class ending where another's begins). Oracle: specification (the
    /// classes the module documents).
    #[test]
    fn each_width_class_marks_the_columns_it_puts_in_doubt_and_no_others() {
        let texts = texts(
            "18.0.0",
            "18.0",
            [
                "0300 ; Mn\nE000..E001 ; Co\n",
                "00A1 ; A\n00A2 ; Na\n00A7..00A8 ; A\n0300 ; A\n231A..231B ; W\n4E00 ; W\n\
                 E000..E002 ; A\n",
                "00A9 ; Emoji\n231A ; Emoji_Presentation\n1F1E6..1F1E7 ; Emoji_Presentation\n\
                 2764 ; Emoji\n",
                "",
                "",
            ],
        );
        let (ranges, _, classes) = ranges(&texts);
        assert_eq!(
            ranges,
            [
                r"('\u{300}', '\u{300}', 0),",
                r"('\u{231a}', '\u{231b}', 2),",
                r"('\u{4e00}', '\u{4e00}', 2),",
                r"('\u{1f1e6}', '\u{1f1e7}', 2),",
            ],
            "the columns as without the classes"
        );
        assert_eq!(
            classes,
            [
                r"('\u{a1}', '\u{a1}', WidthClass::Ambiguous),",
                r"('\u{a7}', '\u{a8}', WidthClass::Ambiguous),",
                r"('\u{231a}', '\u{231a}', WidthClass::EmojiPresentation),",
                r"('\u{e000}', '\u{e001}', WidthClass::PrivateUse),",
                r"('\u{e002}', '\u{e002}', WidthClass::Ambiguous),",
                r"('\u{1f1e6}', '\u{1f1e7}', WidthClass::EmojiPresentation),",
            ],
            "an ambiguous character of one column is in doubt, a mark East Asian Width calls \
             ambiguous is not; private use is its own class, not ambiguous, and its range ends \
             where an ambiguous one begins; a character of emoji presentation is in doubt \
             whatever East Asian Width says of it, a wide one without emoji presentation and an \
             emoji of text presentation are not"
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
