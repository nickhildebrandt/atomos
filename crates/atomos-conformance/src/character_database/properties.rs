// SPDX-License-Identifier: Apache-2.0

//! §6b, the character properties of the text stack: every property of
//! Unicode that `atomos-text` and the libraries beneath it read -- ICU4X's
//! segmenters and properties, unicode-bidi through `atomos-text`'s data
//! source, and harfrust -- made from the same database the width table is
//! made from, into one table, [`TABLE`], which `atomos-text`'s tests hold
//! each library's own data to, code point by code point (decision 0205's
//! one version of Unicode, which the libraries' tables must be of).
//!
//! The table gives every code point its value of each property of
//! the properties the text stack reads, as runs of code points of one value: a line for each,
//! the property's short name, where the run begins and its value, each
//! lasting to the next of its property. A value is written by its short
//! name in `PropertyValueAliases.txt`, whatever name its file gives it, so
//! that a file's defaults (`# @missing:` lines, which name values by their
//! long names) and its lines read alike; `Script_Extensions` as its scripts'
//! short names apart by spaces, in their order, its default the code
//! point's Script; `Bidi_Paired_Bracket` and `Bidi_Mirroring_Glyph` as a code
//! point or `<none>`; a binary property as `Y` or `N`; a property that
//! shares its file with others (`Indic_Conjunct_Break` in
//! `DerivedCoreProperties.txt`) by the lines and defaults that name it;
//! `Canonical_Combining_Class` by its number, its short name. Two columns
//! of `NormalizationTest.txt`'s first part -- each character's normal forms
//! C and D, which Unicode lists for every character they change, saying
//! every other one is its own -- are written as the properties `NFC` and
//! `NFD`: the code points apart by spaces, or `<same>` for the character
//! itself. A code point takes
//! its file's defaults first, in the file's order (UAX #44, section
//! 4.2.10), then its lines; a property whose file states no default takes
//! the one `PropertyValueAliases.txt` states for it, and a binary property
//! `N`. A code point that nothing gives a value is refused, as is a value
//! no alias names: the table is total, and of the database's own names.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use super::{CODE_POINTS, DIRECTORY, Database, Entry, Error, missing, read};

/// The table, from the repository's root: a fixture of `atomos-text`'s
/// tests, the reference they hold the libraries to.
pub const TABLE: &str = "crates/atomos-text/tests/fixtures/character-database/properties.tsv";

/// The files of the database the table is made from, by their names in
/// [`super::DIRECTORY`], in the order [`generated`] takes their texts.
pub const FILES: [&str; 20] = [
    "BidiBrackets.txt",
    "BidiMirroring.txt",
    "DerivedBidiClass.txt",
    "DerivedCombiningClass.txt",
    "DerivedCoreProperties.txt",
    "DerivedGeneralCategory.txt",
    "DerivedJoiningGroup.txt",
    "DerivedJoiningType.txt",
    "EastAsianWidth.txt",
    "emoji-data.txt",
    "GraphemeBreakProperty.txt",
    "IndicSyllabicCategory.txt",
    "LineBreak.txt",
    "NormalizationTest.txt",
    "PropertyValueAliases.txt",
    "ScriptExtensions.txt",
    "Scripts.txt",
    "SentenceBreakProperty.txt",
    "VerticalOrientation.txt",
    "WordBreakProperty.txt",
];

/// The file of the values' names.
const ALIASES: &str = "PropertyValueAliases.txt";

/// The file of the normal forms, whose first part the table reads.
const FORMS: &str = "NormalizationTest.txt";

/// What a character's normal form is written as where it is the character
/// itself.
const SAME: &str = "<same>";

/// Whether a tree holds the table: where it holds the table or a file only
/// the table is made from, the width table's alone holding none of it --
/// `exists` telling of a path from the repository's root whether the tree
/// holds a file there.
pub fn held(exists: impl Fn(&str) -> bool) -> bool {
    exists(TABLE)
        || FILES
            .iter()
            .any(|file| !super::FILES.contains(file) && exists(&format!("{DIRECTORY}{file}")))
}

/// How a property's values are read from its file's lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reading {
    /// A value of the property, the line's second field, by any of its
    /// names.
    Enumerated,
    /// A code point, the second field.
    CodePoint,
    /// A value of the property, the third field, by any of its names.
    Third,
    /// The binary property the second field names, by its long name.
    Binary(&'static str),
    /// The property the second field names, by its short name, of a file
    /// of more than one: its value the third field, by any of its names.
    Named(&'static str),
    /// `Script_Extensions`: scripts' short names apart by spaces, each
    /// code point's default its Script.
    Extensions,
    /// A normal form of [`FORMS`]: C, the line's second column, where
    /// `composed`; else D, its third.
    Form {
        /// Whether the form is C.
        composed: bool,
    },
}

/// A property of the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Property {
    /// Its short name (`PropertyAliases.txt`), which its lines begin with.
    alias: &'static str,
    /// Its long name, as `PropertyValueAliases.txt`'s defaults name it.
    name: &'static str,
    /// The file it is read from.
    file: &'static str,
    /// How.
    reading: Reading,
}

/// Script, which gives `Script_Extensions` its defaults: filled before
/// every other property.
const SCRIPT: Property = Property {
    alias: "sc",
    name: "Script",
    file: "Scripts.txt",
    reading: Reading::Enumerated,
};

/// Every property of the table, in its order: each the text stack's
/// libraries read (the brief uiunicode, roadmap M22.478; decision 0397).
const PROPERTIES: [Property; 28] = [
    Property {
        alias: "gc",
        name: "General_Category",
        file: "DerivedGeneralCategory.txt",
        reading: Reading::Enumerated,
    },
    SCRIPT,
    Property {
        alias: "scx",
        name: "Script_Extensions",
        file: "ScriptExtensions.txt",
        reading: Reading::Extensions,
    },
    Property {
        alias: "lb",
        name: "Line_Break",
        file: "LineBreak.txt",
        reading: Reading::Enumerated,
    },
    Property {
        alias: "GCB",
        name: "Grapheme_Cluster_Break",
        file: "GraphemeBreakProperty.txt",
        reading: Reading::Enumerated,
    },
    Property {
        alias: "InCB",
        name: "Indic_Conjunct_Break",
        file: "DerivedCoreProperties.txt",
        reading: Reading::Named("InCB"),
    },
    Property {
        alias: "WB",
        name: "Word_Break",
        file: "WordBreakProperty.txt",
        reading: Reading::Enumerated,
    },
    Property {
        alias: "SB",
        name: "Sentence_Break",
        file: "SentenceBreakProperty.txt",
        reading: Reading::Enumerated,
    },
    Property {
        alias: "ea",
        name: "East_Asian_Width",
        file: "EastAsianWidth.txt",
        reading: Reading::Enumerated,
    },
    Property {
        alias: "bc",
        name: "Bidi_Class",
        file: "DerivedBidiClass.txt",
        reading: Reading::Enumerated,
    },
    Property {
        alias: "bpb",
        name: "Bidi_Paired_Bracket",
        file: "BidiBrackets.txt",
        reading: Reading::CodePoint,
    },
    Property {
        alias: "bpt",
        name: "Bidi_Paired_Bracket_Type",
        file: "BidiBrackets.txt",
        reading: Reading::Third,
    },
    Property {
        alias: "bmg",
        name: "Bidi_Mirroring_Glyph",
        file: "BidiMirroring.txt",
        reading: Reading::CodePoint,
    },
    Property {
        alias: "jt",
        name: "Joining_Type",
        file: "DerivedJoiningType.txt",
        reading: Reading::Enumerated,
    },
    Property {
        alias: "jg",
        name: "Joining_Group",
        file: "DerivedJoiningGroup.txt",
        reading: Reading::Enumerated,
    },
    Property {
        alias: "InSC",
        name: "Indic_Syllabic_Category",
        file: "IndicSyllabicCategory.txt",
        reading: Reading::Enumerated,
    },
    Property {
        alias: "vo",
        name: "Vertical_Orientation",
        file: "VerticalOrientation.txt",
        reading: Reading::Enumerated,
    },
    Property {
        alias: "ccc",
        name: "Canonical_Combining_Class",
        file: "DerivedCombiningClass.txt",
        reading: Reading::Enumerated,
    },
    Property {
        alias: "NFD",
        name: "NFD",
        file: FORMS,
        reading: Reading::Form { composed: false },
    },
    Property {
        alias: "NFC",
        name: "NFC",
        file: FORMS,
        reading: Reading::Form { composed: true },
    },
    Property {
        alias: "Emoji",
        name: "Emoji",
        file: "emoji-data.txt",
        reading: Reading::Binary("Emoji"),
    },
    Property {
        alias: "EPres",
        name: "Emoji_Presentation",
        file: "emoji-data.txt",
        reading: Reading::Binary("Emoji_Presentation"),
    },
    Property {
        alias: "EMod",
        name: "Emoji_Modifier",
        file: "emoji-data.txt",
        reading: Reading::Binary("Emoji_Modifier"),
    },
    Property {
        alias: "EBase",
        name: "Emoji_Modifier_Base",
        file: "emoji-data.txt",
        reading: Reading::Binary("Emoji_Modifier_Base"),
    },
    Property {
        alias: "EComp",
        name: "Emoji_Component",
        file: "emoji-data.txt",
        reading: Reading::Binary("Emoji_Component"),
    },
    Property {
        alias: "ExtPict",
        name: "Extended_Pictographic",
        file: "emoji-data.txt",
        reading: Reading::Binary("Extended_Pictographic"),
    },
    Property {
        alias: "XIDS",
        name: "XID_Start",
        file: "DerivedCoreProperties.txt",
        reading: Reading::Binary("XID_Start"),
    },
    Property {
        alias: "XIDC",
        name: "XID_Continue",
        file: "DerivedCoreProperties.txt",
        reading: Reading::Binary("XID_Continue"),
    },
];

/// A value no line and no default gives, while a partition is filled: no
/// index of a name, as no vector holds `usize::MAX` of them.
const UNSET: usize = usize::MAX;

/// The values of one property over every code point, while it is filled:
/// as runs, each where it begins and its value's index -- the work of a
/// line the runs it covers, never its code points one by one.
#[derive(Clone)]
struct Partition {
    /// The names of the values, by their indices.
    names: Vec<String>,
    /// Each name's index.
    indices: BTreeMap<String, usize>,
    /// Where each run begins, and its value: [`UNSET`] where it has none
    /// yet. U+0000 always begins one, and each lasts to the next.
    starts: BTreeMap<usize, usize>,
}

impl Partition {
    /// A partition no code point of which has a value.
    fn new() -> Self {
        Self {
            names: Vec::new(),
            indices: BTreeMap::new(),
            starts: BTreeMap::from([(0, UNSET)]),
        }
    }

    /// The code points of `entry` given `value`: the runs it covers
    /// replaced by one, and the value after it kept where it was.
    fn fill(&mut self, entry: &Entry<'_>, value: &str) {
        let index = if let Some(&index) = self.indices.get(value) {
            index
        } else {
            let index = self.names.len();
            self.names.push(value.to_owned());
            self.indices.insert(value.to_owned(), index);
            index
        };
        let span = entry.span();
        let (first, after) = (*span.start(), span.end() + 1);
        let resumed = self
            .starts
            .range(..=after)
            .next_back()
            .map_or(UNSET, |(_, index)| *index);
        let mut covered = self.starts.split_off(&first);
        let mut kept = covered.split_off(&after);
        if after < CODE_POINTS {
            kept.entry(after).or_insert(resumed);
        }
        self.starts.insert(first, index);
        self.starts.append(&mut kept);
    }
}

/// The names `PropertyValueAliases.txt` gives the values of the
/// properties: each name of a value, by its property's short name, to the
/// value's short name; and the defaults its `# @missing:` lines state, by
/// the property's long name.
struct Aliases<'a> {
    /// `(property, name)` to the short name.
    names: BTreeMap<(&'a str, &'a str), &'a str>,
    /// A property's long name to its defaults.
    defaults: BTreeMap<&'a str, Vec<Entry<'a>>>,
}

impl<'a> Aliases<'a> {
    /// The aliases `text` states: each line `<property>; <short>; <long>
    /// [; <other>...]`, every name of the value its short one's -- a
    /// combining class's short name its number; and `stated`, its defaults,
    /// each of a property by its long name, then its value.
    fn read(text: &'a str, stated: &[Entry<'a>]) -> Result<Self, Error> {
        let mut names = BTreeMap::new();
        for (index, line) in text.lines().enumerate() {
            let data = line.split_once('#').map_or(line, |(data, _)| data).trim();
            if data.is_empty() {
                continue;
            }
            let fields: Vec<&str> = data.split(';').map(str::trim).collect();
            let [owner, short, _, ..] = fields[..] else {
                return Err(Error::Malformed { line: index + 1 });
            };
            if short.contains(['\t', '\r']) {
                return Err(Error::Unwritable {
                    line: index + 1,
                    value: short.to_owned(),
                });
            }
            for name in &fields[1..] {
                names.insert((owner, *name), short);
            }
        }
        let mut defaults: BTreeMap<&str, Vec<Entry<'_>>> = BTreeMap::new();
        for default in stated {
            defaults.entry(default.value).or_default().push(Entry {
                value: default.rest,
                rest: "",
                ..*default
            });
        }
        Ok(Self { names, defaults })
    }

    /// The short name of `value`, a value of the property `property` by any
    /// of its names, as `file` gives it.
    fn short(
        &self,
        file: &'static str,
        property: &'static str,
        value: &str,
    ) -> Result<&'a str, Error> {
        self.names
            .get(&(property, value))
            .copied()
            .ok_or_else(|| Error::Unaliased {
                file,
                property,
                value: value.to_owned(),
            })
    }
}

/// The table, as `atomos-text`'s tests hold it in [`TABLE`], made from the
/// files' texts in the order of [`FILES`].
///
/// # Errors
///
/// A file that does not read ([`read`], [`missing`]), files of different
/// versions of Unicode, a value `PropertyValueAliases.txt` names not, and a
/// code point a property gives no value.
pub fn generated(texts: [&str; 20]) -> Result<String, Error> {
    let mut databases = BTreeMap::new();
    let mut defaults = BTreeMap::new();
    for (file, text) in FILES.into_iter().zip(texts) {
        let unread = |why| Error::Unread {
            file,
            why: Box::new(why),
        };
        // The aliases' lines are no ranges of code points: of that file,
        // its version and its defaults are read here, its names below; and
        // the normal forms' are their own columns.
        let database = if file == ALIASES || file == FORMS {
            Database {
                version: super::version(text)
                    .ok_or(Error::Unversioned)
                    .map_err(unread)?,
                entries: if file == FORMS {
                    forms(text).map_err(unread)?
                } else {
                    Vec::new()
                },
            }
        } else {
            read(text).map_err(unread)?
        };
        databases.insert(file, database);
        defaults.insert(file, missing(text).map_err(unread)?);
    }
    let version = super::versions(FILES.iter().map(|file| (*file, &databases[file])))?;
    let aliases_text = FILES
        .iter()
        .zip(texts)
        .find_map(|(file, text)| (*file == ALIASES).then_some(text))
        .unwrap_or_default();
    let aliases = Aliases::read(aliases_text, &defaults[ALIASES]).map_err(|why| Error::Unread {
        file: ALIASES,
        why: Box::new(why),
    })?;
    let mut out = String::new();
    let _ = write!(
        out,
        "# @generated by `cargo xtask ci --fix` (atomos_conformance::character_database) from the\n\
         # Unicode Character Database {version}'s files atomos-terminal-text holds, derived from them\n\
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
         version\t{version}\n"
    );
    let fill = |property: Property, start| {
        filled(
            property,
            &databases[property.file],
            &defaults[property.file],
            &aliases,
            start,
        )
    };
    let scripts = fill(SCRIPT, Partition::new())?;
    for property in PROPERTIES {
        if property == SCRIPT {
            runs(&mut out, property, &scripts)?;
            continue;
        }
        let start = if property.reading == Reading::Extensions {
            scripts.clone()
        } else {
            Partition::new()
        };
        runs(&mut out, property, &fill(property, start)?)?;
    }
    Ok(out)
}

/// `partition`'s runs, as lines of `property` written to `out`.
///
/// # Errors
///
/// A code point the partition gives no value.
fn runs(out: &mut String, property: Property, partition: &Partition) -> Result<(), Error> {
    // Two runs side by side of one value are one: each value's index is
    // its name's own.
    let mut last = None;
    for (&code, &index) in &partition.starts {
        if last != Some(index) {
            let value = partition.names.get(index).ok_or(Error::Uncovered {
                file: property.file,
                code,
            })?;
            let _ = writeln!(out, "{}\t{code:04X}\t{value}", property.alias);
            last = Some(index);
        }
    }
    Ok(())
}

/// The values of `property` over every code point, from its file's
/// `database` and `defaults`, laid over `partition`: none, or Script's for
/// `Script_Extensions`, whose defaults they are.
fn filled(
    property: Property,
    database: &Database<'_>,
    defaults: &[Entry<'_>],
    aliases: &Aliases<'_>,
    mut partition: Partition,
) -> Result<Partition, Error> {
    let short = |value: &str| aliases.short(property.file, property.alias, value);
    let stated = aliases
        .defaults
        .get(property.name)
        .map_or(&[][..], Vec::as_slice);
    match property.reading {
        Reading::Binary(_) => partition.fill(&whole(), "N"),
        Reading::Form { .. } => partition.fill(&whole(), SAME),
        Reading::Extensions => {}
        Reading::Named(name) => {
            // The aliases' defaults are this property's; the file's, of
            // each of its properties, those that name it.
            let named = defaults
                .iter()
                .filter(|default| default.value == name)
                .map(|default| (default, default.rest));
            for (default, value) in stated
                .iter()
                .map(|default| (default, default.value))
                .chain(named)
            {
                partition.fill(default, short(value)?);
            }
        }
        Reading::Enumerated | Reading::Third | Reading::CodePoint => {
            for default in stated.iter().chain(defaults) {
                let value = match property.reading {
                    Reading::CodePoint => code_point(property, default.value)?,
                    _ => short(default.value)?.to_owned(),
                };
                partition.fill(default, &value);
            }
        }
    }
    for entry in &database.entries {
        let value = match property.reading {
            Reading::Enumerated => short(entry.value)?.to_owned(),
            Reading::Third => short(entry.rest)?.to_owned(),
            Reading::CodePoint => code_point(property, entry.value)?,
            Reading::Binary(name) if entry.value == name => "Y".to_owned(),
            Reading::Named(name) if entry.value == name => short(entry.rest)?.to_owned(),
            Reading::Binary(_) | Reading::Named(_) => continue,
            Reading::Form { composed } => {
                let form = if composed { entry.value } else { entry.rest };
                sequence(property, entry.first, form)?
            }
            Reading::Extensions => {
                let mut names = Vec::new();
                for name in entry.value.split_whitespace() {
                    names.push(aliases.short(property.file, "sc", name)?);
                }
                names.join(" ")
            }
        };
        partition.fill(entry, &value);
    }
    Ok(partition)
}

/// The first part of `NormalizationTest.txt`'s `text`: each line's
/// character, its normal form C as the entry's value and D as its rest.
///
/// # Errors
///
/// A line of the part that is not a character and its forms, apart by
/// semicolons.
fn forms(text: &str) -> Result<Vec<Entry<'_>>, Error> {
    let mut part = "";
    let mut entries = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if let Some(name) = line.strip_prefix('@') {
            part = name.split_whitespace().next().unwrap_or_default();
            continue;
        }
        let data = line.split_once('#').map_or(line, |(data, _)| data).trim();
        if part != "Part1" || data.is_empty() {
            continue;
        }
        let fields: Vec<&str> = data.split(';').map(str::trim).collect();
        let [source, composed, decomposed, ..] = fields[..] else {
            return Err(Error::Malformed { line: index + 1 });
        };
        let Some(code) = scalar(source) else {
            return Err(Error::Malformed { line: index + 1 });
        };
        entries.push(Entry {
            first: code,
            last: code,
            value: composed,
            rest: decomposed,
        });
    }
    Ok(entries)
}

/// The normal form `form` of the code point `code`, as the table writes
/// it: [`SAME`] where it is the code point itself, else its code points
/// apart by spaces.
fn sequence(property: Property, code: u32, form: &str) -> Result<String, Error> {
    let uncoded = || Error::Uncoded {
        file: property.file,
        property: property.alias,
        value: form.to_owned(),
    };
    let mut codes = Vec::new();
    for part in form.split_whitespace() {
        codes.push(scalar(part).ok_or_else(uncoded)?);
    }
    if codes.is_empty() {
        return Err(uncoded());
    }
    if codes == [code] {
        return Ok(SAME.to_owned());
    }
    let written: Vec<String> = codes.iter().map(|code| format!("{code:04X}")).collect();
    Ok(written.join(" "))
}

/// The code point `text` names, written in four to six hexadecimal digits,
/// where it is one: no more than U+10FFFF.
fn scalar(text: &str) -> Option<u32> {
    super::code_point(text).filter(|code| *code <= super::LAST)
}

/// Every code point, as a line naming them all would.
const fn whole() -> Entry<'static> {
    Entry {
        first: 0,
        last: super::LAST,
        value: "",
        rest: "",
    }
}

/// A code point as a value of `property` -- `<none>` as it is, any other
/// written in four to six upper-case hexadecimal digits, as the table
/// writes code points.
fn code_point(property: Property, value: &str) -> Result<String, Error> {
    if value == "<none>" {
        return Ok(value.to_owned());
    }
    super::code_point(value)
        .map(|code| format!("{code:04X}"))
        .ok_or_else(|| Error::Uncoded {
            file: property.file,
            property: property.alias,
            value: value.to_owned(),
        })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::super::{DIRECTORY, SMALL_DATABASE, SMALL_PROPERTIES_TABLE};
    use super::{Error, FILES, generated};

    /// The small database's texts in the order of [`FILES`], `file`'s
    /// replaced by `text` where one is given.
    fn texts(replaced: Option<(&str, &str)>) -> [String; 20] {
        FILES.map(|file| {
            if let Some((_, text)) = replaced.filter(|(named, _)| *named == file) {
                return text.to_owned();
            }
            let path = format!("{DIRECTORY}{file}");
            let (_, text) = SMALL_DATABASE
                .iter()
                .find(|(held, _)| *held == path)
                .expect("the small database holds every file of the table");
            (*text).to_owned()
        })
    }

    /// What the texts make.
    fn made(texts: &[String; 20]) -> Result<String, Error> {
        generated(texts.each_ref().map(String::as_str))
    }

    /// Verifies: REQ-TEXT-1. Technique: decision-table (each way a value is
    /// read: a file's value by its long and short names, its defaults in
    /// order, a later default over an earlier, a line over a default, a
    /// third field, a code point, `<none>`, a binary property, a script's
    /// extensions and their default, a property whose default the aliases
    /// state, a combining class by its number, a property of a file of
    /// more than one by its lines and its file's default over the aliases',
    /// another's line skipped, a normal form that is the character, one that
    /// is another and one of two code points, a line of another part of the
    /// normal forms' file passed over). Oracle:
    /// specification (UAX #44, sections 4.2.10 and 5.8; the table's form
    /// as the module documents it).
    #[test]
    fn the_small_database_makes_its_table_and_makes_it_again_alike() {
        let texts = texts(None);
        let table = made(&texts).expect("it generates");
        assert_eq!(table, SMALL_PROPERTIES_TABLE);
        let linkers = runs(&table, "InCB");
        assert_eq!(value_of(&linkers, 0x094d), Some("Linker"));
        assert_eq!(value_of(&linkers, 0x10_ffff), Some("None"));
        assert_eq!(made(&texts), Ok(table), "two runs, the same bytes");
    }

    /// What the small database makes with `file`'s text `text`: refused.
    fn refused(file: &str, text: &str) -> Error {
        made(&texts(Some((file, text)))).expect_err(file)
    }

    /// Verifies: REQ-TEXT-1. Technique: fault injection (a value no alias
    /// names -- of a line, of a third field, of a script among extensions,
    /// of a property of a file of more than one -- and a code point that is
    /// none, of a line and of a default). Oracle: specification (each
    /// refused, by its file and property).
    #[test]
    fn a_value_the_database_names_not_is_refused_by_its_file() {
        assert_eq!(
            refused(
                "LineBreak.txt",
                "# LineBreak-17.0.0.txt\n# @missing: 0000..10FFFF; XX\n0028 ; QQ\n"
            ),
            Error::Unaliased {
                file: "LineBreak.txt",
                property: "lb",
                value: "QQ".to_owned(),
            }
        );
        assert_eq!(
            refused(
                "BidiMirroring.txt",
                "# BidiMirroring-17.0.0.txt\n# @missing: 0000..10FFFF; <none>\n0028; 00G9\n"
            ),
            Error::Uncoded {
                file: "BidiMirroring.txt",
                property: "bmg",
                value: "00G9".to_owned(),
            }
        );
        assert_eq!(
            refused(
                "BidiMirroring.txt",
                "# BidiMirroring-17.0.0.txt\n# @missing: 0000..10FFFF; 00G9\n"
            ),
            Error::Uncoded {
                file: "BidiMirroring.txt",
                property: "bmg",
                value: "00G9".to_owned(),
            }
        );
        assert_eq!(
            refused(
                "BidiBrackets.txt",
                "# BidiBrackets-17.0.0.txt\n0028; 0029; q\n"
            ),
            Error::Unaliased {
                file: "BidiBrackets.txt",
                property: "bpt",
                value: "q".to_owned(),
            }
        );
        assert_eq!(
            refused(
                "ScriptExtensions.txt",
                "# ScriptExtensions-17.0.0.txt\n0640 ; Arab Qaaa\n"
            ),
            Error::Unaliased {
                file: "ScriptExtensions.txt",
                property: "sc",
                value: "Qaaa".to_owned(),
            }
        );
        assert_eq!(
            refused(
                "DerivedCoreProperties.txt",
                "# DerivedCoreProperties-17.0.0.txt\n# @missing: 0000..10FFFF; InCB; None\n\
                 094D ; InCB; Q\n"
            ),
            Error::Unaliased {
                file: "DerivedCoreProperties.txt",
                property: "InCB",
                value: "Q".to_owned(),
            }
        );
    }

    /// Verifies: REQ-TEXT-1. Technique: fault injection (a normal form
    /// that names no code point, one that names none, a line of the forms'
    /// part of too few columns and one of no character, a name of a value
    /// that holds a tab and one that holds a carriage return). Oracle:
    /// specification (each refused, by its file; the table's lines are
    /// apart by tabs and line breaks, so no value holds one).
    #[test]
    fn a_normal_form_or_a_name_the_table_cannot_hold_is_refused() {
        let forms = |line: &str| {
            refused(
                "NormalizationTest.txt",
                &format!("# NormalizationTest-17.0.0.txt\n@Part1 # each character\n{line}\n"),
            )
        };
        let unread = |file: &'static str, why| Error::Unread {
            file,
            why: Box::new(why),
        };
        assert_eq!(
            forms("00C0;00G0;0041 0300;00C0;0041 0300;"),
            Error::Uncoded {
                file: "NormalizationTest.txt",
                property: "NFC",
                value: "00G0".to_owned(),
            }
        );
        assert_eq!(
            forms("00C0;;0041 0300;00C0;0041 0300;"),
            Error::Uncoded {
                file: "NormalizationTest.txt",
                property: "NFC",
                value: String::new(),
            }
        );
        assert_eq!(
            forms("00C0;00C0"),
            unread("NormalizationTest.txt", Error::Malformed { line: 3 })
        );
        assert_eq!(
            forms("0041 0300;00C0;0041 0300;00C0;0041 0300;"),
            unread("NormalizationTest.txt", Error::Malformed { line: 3 })
        );
        for value in ["X\tX", "X\rX"] {
            assert_eq!(
                refused(
                    "PropertyValueAliases.txt",
                    &format!("# PropertyValueAliases-17.0.0.txt\nlb ; {value} ; XX ; Unknown\n"),
                ),
                unread(
                    "PropertyValueAliases.txt",
                    Error::Unwritable {
                        line: 2,
                        value: value.to_owned(),
                    }
                )
            );
        }
    }

    /// Verifies: REQ-TEXT-1. Technique: fault injection (a code point no
    /// line and no default gives a value, a default that does not read, an
    /// alias line of two fields, a file of another version, an aliases'
    /// file of no version, a line that does not read). Oracle:
    /// specification (each refused, by its file).
    #[test]
    fn a_database_that_makes_no_whole_table_is_refused_by_its_file() {
        assert_eq!(
            refused(
                "LineBreak.txt",
                "# LineBreak-17.0.0.txt\n# @missing: 0001..10FFFF; XX\n"
            ),
            Error::Uncovered {
                file: "LineBreak.txt",
                code: 0,
            }
        );
        assert_eq!(
            refused(
                "LineBreak.txt",
                "# LineBreak-17.0.0.txt\n# @missing: zz; XX\n"
            ),
            Error::Unread {
                file: "LineBreak.txt",
                why: Box::new(Error::Malformed { line: 2 }),
            }
        );
        assert_eq!(
            refused(
                "PropertyValueAliases.txt",
                "# PropertyValueAliases-17.0.0.txt\nlb ; XX\n"
            ),
            Error::Unread {
                file: "PropertyValueAliases.txt",
                why: Box::new(Error::Malformed { line: 2 }),
            }
        );
        assert_eq!(
            refused("PropertyValueAliases.txt", "lb ; XX ; Unknown\n"),
            Error::Unread {
                file: "PropertyValueAliases.txt",
                why: Box::new(Error::Unversioned),
            }
        );
        assert_eq!(
            refused(
                "Scripts.txt",
                "# Scripts-16.0.0.txt\n# @missing: 0000..10FFFF; Unknown\n"
            ),
            Error::Versions {
                file: "Scripts.txt",
                version: "16.0.0".to_owned(),
                first: "BidiBrackets.txt",
                expected: "17.0.0".to_owned(),
            }
        );
        assert_eq!(
            refused(
                "VerticalOrientation.txt",
                "# VerticalOrientation-17.0.0.txt\n# @missing: 0000..10FFFF; R\nzz ; U\n"
            ),
            Error::Unread {
                file: "VerticalOrientation.txt",
                why: Box::new(Error::Malformed { line: 3 }),
            }
        );
    }

    /// The runs of `property` in `table`: where each begins and its value.
    fn runs<'a>(table: &'a str, property: &str) -> Vec<(u32, &'a str)> {
        table
            .lines()
            .filter_map(|line| {
                let mut fields = line.split('\t');
                (fields.next() == Some(property)).then_some(())?;
                let start = u32::from_str_radix(fields.next()?, 16).ok()?;
                Some((start, fields.next()?))
            })
            .collect()
    }

    /// The value `runs` give `code`: the last run's that begins at or
    /// below it.
    fn value_of<'a>(runs: &[(u32, &'a str)], code: u32) -> Option<&'a str> {
        let after = runs.partition_point(|(start, _)| *start <= code);
        after.checked_sub(1).map(|at| runs[at].1)
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::with_cases(
            8,
            "Each case makes the whole table, every property over every code point: eight cases \
             a run, as the lines are few."
        ))]

        /// Verifies: REQ-TEXT-1. Technique: property-based (lines of a
        /// property laid over its default in any order, overlapping none).
        /// Oracle: model (the value each code point was given last).
        #[test]
        fn every_code_point_reads_back_the_value_its_lines_gave_it(
            lines in prop::collection::vec((0_usize..0x300, 1_usize..0x40, 0_usize..3), 0..12),
        ) {
            use std::fmt::Write as _;
            const VALUES: [&str; 3] = ["OP", "CP", "XX"];
            let mut model = vec!["XX"; 0x400];
            let mut text = "# LineBreak-17.0.0.txt\n# @missing: 0000..10FFFF; XX\n".to_owned();
            let mut taken = vec![false; 0x400];
            for (first, length, value) in lines {
                let span = first..=first + length - 1;
                if taken[span.clone()].iter().any(|taken| *taken) {
                    continue;
                }
                taken[span.clone()].fill(true);
                model[span.clone()].fill(VALUES[value]);
                let _ = writeln!(text, "{:04X}..{:04X} ; {}", span.start(), span.end(), VALUES[value]);
            }
            let table = made(&texts(Some(("LineBreak.txt", &text)))).expect("it generates");
            let runs = runs(&table, "lb");
            for (code, expected) in (0_u32..).zip(&model) {
                prop_assert_eq!(value_of(&runs, code), Some(*expected), "U+{:04X}", code);
            }
            prop_assert_eq!(value_of(&runs, 0x10_ffff), Some("XX"));
        }
    }
}
