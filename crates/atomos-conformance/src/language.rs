// SPDX-License-Identifier: Apache-2.0

//! §1: English throughout, in every text file of the tree, whatever it is
//! called -- a hook, a fixture, a data table.
//!
//! - A text is UTF-8, or no reading of its characters can hold it. A file
//!   with a NUL byte is no text: a compressed layer, an image. Nor is a PDF
//!   file (`.pdf`): binary by its format, whose second line ISO 32000-2
//!   section 7.5.2 asks to be a comment of bytes above 127, its strings
//!   and streams bytes of any value; its text is its objects', which the
//!   PDF engine's tests read. A fuzz
//!   corpus's entry that is not UTF-8 is bytes a parser is fed, invalid on
//!   purpose; one that is UTF-8 is held as every text is.
//! - No character that is there and cannot be seen -- a zero-width space, a
//!   direction override (Unicode's general category Cf) -- anywhere: text
//!   that reads one way and compiles or compares another. A message
//!   catalogue alone may hold the invisible characters translations are
//!   written with ([`MARKS`]).
//! - Its letters are ASCII. Typographic characters are fine in English
//!   prose; non-ASCII *letters* are the signal. The exceptions are an
//!   allow-list of places ([`ALLOWED`], [`PATTERNS`]), the upstream files
//!   a register pins byte for byte by their hashes ([`PINNED`]), and of
//!   letters that are symbols ([`SYMBOLS`]): proper names that must be
//!   spelled as they are, translations, and the constants a calculator
//!   writes.
//!
//! Read as characters, never under a locale: the shell's check read
//! nothing under the C locale (defect D3 of the CI research).

use std::collections::BTreeSet;

use atomos_fnmatch::Flags;
use regex::Regex;

use crate::{Case, Class, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-LANGUAGE-1";

/// Files whose text is read as it ships: the tz database's country table
/// spells four countries -- the Aland Islands, Cote d'Ivoire, Curacao and
/// Reunion -- with the letters their names have; the desktop's places are
/// written as libgweather writes them (decisions 0108 and 0206), proper
/// names its catalogue looks up by those very letters.
const ALLOWED: [&str; 2] = [
    "crates/atomos-config/data/iso3166.tab",
    "crates/atomos-places/data/locations.tsv",
];

/// Places whose files are not English by definition, each a pattern whose
/// `*` stands for any text, of a path from the directory its crate is in --
/// the crate's folder and the path within it ([`from_crates_place`]): a
/// message catalogue -- a desktop crate's `po/<language>.po` or a test's
/// catalogue fixture -- since atomos Desktop ships every language
/// (docs/desktop/rules.md section 9, decision 0105); the authors of what a
/// desktop crate ports, by their names as they spell them (§11, decision
/// 0103); the Wayland protocols' XML, byte for byte as upstream releases it
/// and pinned so (roadmap M22.74); and AWS's Smithy model of S3 and its
/// error codes, byte for byte as AWS publishes them and pinned so (decision
/// 0348), whose documentation quotes names in the letters they are spelled
/// with; the EU's trusted lists, byte for byte as their publishers signed
/// them and pinned so, the names the law has them give in each language of
/// the territory (decision 0321); and the goldens of Pango's positions,
/// which hold every catalogue's translations as they are laid out (roadmap
/// M22.462), and their fixed corpus, the translations as they were written
/// once, their invisible characters escaped in both.
const PATTERNS: [&str; 8] = [
    "atomos-*/po/*.po",
    "atomos-*/tests/fixtures/translation/*.po",
    "atomos-*/ATTRIBUTION.md",
    "atomos-wayland-protocols/protocols/*.xml",
    "atomos-s3/model/*.json",
    "atomos-trusted-list/tests/fixtures/lists/*.xml",
    "atomos-desktop-testkit/tests/golden/positions/*.txt",
    "atomos-desktop-testkit/tests/fixtures/positions/*.txt",
];

/// The register of the upstream files the tree pins by their hashes whose
/// text quotes letters as they are spelled: the files of the tree's one
/// Unicode Character Database (decision 0397), each named in a row with
/// its SHA-256 as Unicode publishes it and as the tree holds it, to which
/// atomos-terminal-text's tests hold it -- their comments show each
/// normal form, case folding and special casing in the characters it is
/// of. A file of the database a row names with the two digests one is
/// Unicode's text byte for byte, and not English by definition
/// ([`pinned`]): the next file taken in needs no line here. Every file is
/// judged by it ([`Reach::File`]'s context).
const PINNED: &str = "crates/atomos-terminal-text/data/character-database/sources.tsv";

/// A register of the cases: two files held as published, one held
/// without its comments' ends, and a row of no file of the database.
const REGISTER: &str = "# The files.\n\
                        NormalizationTest.txt\thttps://u/N\taa\taa\n\
                        SpecialCasing.txt\thttps://u/S\tbb\tbb\n\
                        emoji-data.txt\thttps://u/e\tcc\tdd\n\
                        ../a.txt\thttps://u/a\tee\tee\n";

/// The files [`PINNED`] names held byte for byte, by their paths: a row's
/// file, beside the register, whose SHA-256 as published and as held are
/// one.
fn pinned(tree: &Tree) -> BTreeSet<String> {
    let Some(register) = tree
        .file(PINNED)
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
    else {
        return BTreeSet::new();
    };
    let directory = PINNED
        .rsplit_once('/')
        .map_or("", |(directory, _)| directory);
    register
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| match line.split('\t').collect::<Vec<_>>()[..] {
            [file, _, published, held] if published == held && !file.contains('/') => {
                Some(format!("{directory}/{file}"))
            }
            _ => None,
        })
        .collect()
}

/// `path` from the directory its crate is in: the crate's folder and the
/// path within it -- `atomos-a/po/de.po` of `crates/atomos-a/po/de.po` and
/// of `crates/desktop/apps/a/atomos-a/po/de.po` alike
/// ([`crate::domains::in_crate`]); none for a path in no crate.
fn from_crates_place(path: &str) -> Option<&str> {
    let krate = crate::domains::in_crate(path)?;
    path.get(krate.directory.len() - krate.folder.len()..)
}

/// Whether the file at `path` is not English by definition: a file of
/// [`ALLOWED`], or one a pattern of [`PATTERNS`] matches.
fn is_allowed(path: &str) -> bool {
    ALLOWED.contains(&path)
        || from_crates_place(path)
            .is_some_and(|from| PATTERNS.iter().any(|pattern| matches(pattern, from)))
}

/// A letter beyond ASCII but those that are symbols, not words: the
/// constants pi and tau, and the prefix micro (Greek mu and the micro
/// sign), as a calculator's keys, units and expressions write them.
const FOREIGN: &str = r"[\p{L}--[\x00-\x7F\x{3C0}\x{3C4}\x{3BC}\x{B5}]]";

/// The invisible characters a translation is written with: the soft
/// hyphen, the zero-width space that parts the words of Khmer and Lao, the
/// joiners and non-joiners of Persian and of the scripts of India, the word
/// joiner, and the marks, embeddings and isolates of bidirectional text a
/// catalogue of Hebrew, Arabic or Persian sets around a word in Latin
/// letters (Unicode's UAX #9 and UAX #14). In a catalogue alone; a
/// byte-order mark is a fault there too.
const UNMARKED: &str =
    r"[\p{Cf}--[\x{AD}\x{61C}\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2060}\x{2066}-\x{2069}]]";

/// A character there and not seen: Unicode's general category Cf. A
/// catalogue may hold the marks of translations ([`UNMARKED`]).
const INVISIBLE: &str = r"\p{Cf}";

/// This rule's source, where an expression of its own that is refused is
/// said: a rule that cannot look never passes.
const SOURCE: &str = "crates/atomos-conformance/src/language.rs";

/// `expression`, built, or a finding saying it could not be.
fn compiled(expression: &str) -> Result<Regex, Finding> {
    Regex::new(expression).map_err(|error| Finding {
        path: SOURCE.to_owned(),
        line: 0,
        column: 0,
        rule: ID,
        message: format!(
            "the expression {expression} is refused, so nothing is looked for: {}",
            atomos_error::said(&error)
        ),
    })
}

/// The places of a fuzz corpus's entries.
const CORPUS: &str = "fuzz/corpus/";

/// How many lines a finding names.
const NAMED: usize = 3;

/// Whether `path` matches `pattern`, whose `*` stands for any text, the
/// slash included: `fnmatch(3)` with no flags, as the shell's `[[ == ]]`
/// reads it.
fn matches(pattern: &str, path: &str) -> bool {
    atomos_fnmatch::matches(pattern, path, Flags::NONE)
}

/// The numbers, from one, of the first lines of `lines` that `faulty`
/// holds of, and the first of those lines.
fn faulty<'a, Line: ?Sized + 'a>(
    lines: impl Iterator<Item = &'a Line>,
    faulty: impl Fn(&Line) -> bool,
) -> (Vec<usize>, Option<&'a Line>) {
    let mut numbers = Vec::new();
    let mut first = None;
    for (index, line) in lines.enumerate() {
        if numbers.len() == NAMED {
            break;
        }
        if faulty(line) {
            numbers.push(index + 1);
            first = first.or(Some(line));
        }
    }
    (numbers, first)
}

/// Every text of the tree that is not UTF-8, holds an invisible character
/// or a letter that is not ASCII where no exception reaches it.
fn check(tree: &Tree) -> Vec<Finding> {
    checked(tree, [INVISIBLE, UNMARKED, FOREIGN])
}

/// [`check`], by the `expressions` of an invisible character, one a
/// catalogue may not hold, and a letter beyond ASCII that is no symbol.
fn checked(tree: &Tree, expressions: [&str; 3]) -> Vec<Finding> {
    let compiled = expressions.map(compiled);
    let [Ok(invisible), Ok(unmarked), Ok(foreign)] = &compiled else {
        return compiled
            .into_iter()
            .filter_map(|compiled| compiled.map_or_else(Some, |_| None))
            .collect();
    };
    let pinned = pinned(tree);
    let mut findings = Vec::new();
    for (path, bytes) in tree.under(&[""]) {
        // No text: a NUL among its bytes, or no character but newlines.
        // And nothing to find in ASCII alone: UTF-8, with no character of
        // Cf and no letter beyond it.
        if bytes.contains(&0)
            || crate::syntax::has_extension(path, "pdf")
            || bytes.iter().all(|byte| *byte == b'\n')
            || bytes.is_ascii()
        {
            continue;
        }
        let mut finding = |numbers: Vec<usize>, message: String| {
            findings.push(Finding {
                path: path.to_owned(),
                line: numbers.first().copied().unwrap_or_default(),
                column: 0,
                rule: ID,
                message: format!(
                    "{message} (line(s) {})",
                    numbers
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(" ")
                ),
            });
        };
        let Ok(text) = std::str::from_utf8(bytes) else {
            if !path.starts_with(CORPUS) {
                let lines = bytes.split(|byte| *byte == b'\n');
                let (numbers, _) = faulty(lines, |line: &[u8]| std::str::from_utf8(line).is_err());
                finding(
                    numbers,
                    "is not UTF-8: write it in UTF-8; what another encoding holds no check reads"
                        .to_owned(),
                );
            }
            continue;
        };
        let allowed = is_allowed(path) || pinned.contains(path);
        let invisible = if allowed && crate::syntax::has_extension(path, "po") {
            unmarked
        } else {
            invisible
        };
        if invisible.is_match(text) {
            let (numbers, _) = faulty(text.split('\n'), |line: &str| invisible.is_match(line));
            finding(
                numbers,
                "contains an invisible formatting character: remove it; if it was meant, write \
                 what it means in words"
                    .to_owned(),
            );
        }
        if allowed || !foreign.is_match(text) {
            continue;
        }
        let (numbers, first) = faulty(text.split('\n'), |line: &str| foreign.is_match(line));
        finding(
            numbers,
            format!(
                "contains non-ASCII letters, \"{}\": rewrite the passage in English (no exempt \
                 path)",
                first.unwrap_or_default().trim()
            ),
        );
    }
    findings
}

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    paragraph: "§1",
    holds: "every text is UTF-8, with no invisible character, its letters ASCII but where an \
            exception names the place",
    // Positive (decision 0279): UTF-8 and an allow-list of letters and
    // places; the invisible characters are the security half (measurement
    // 0182: a text that reads one way and compiles another).
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::File {
        kinds: &[],
        context: &[PINNED],
    },
    places: &[""],
    reads: Reads::Text,
    check,
    breakers: &[
        Case {
            name: "a letter of another language",
            files: &[("notes.txt", "caf\u{e9}\n")],
            links: &[],
        },
        Case {
            name: "a zero-width space",
            files: &[("notes.txt", "zero\u{200b}width\n")],
            links: &[],
        },
        Case {
            name: "a letter in a fuzz seed that is UTF-8, a text like any other",
            files: &[("fuzz/corpus/read_x/seed.txt", "caf\u{e9}\n")],
            links: &[],
        },
        Case {
            name: "a byte-order mark in a catalogue",
            files: &[("crates/atomos-alpha/po/de.po", "\u{feff}msgid \"\"\n")],
            links: &[],
        },
        // A Rust source read as text, as every file is: the registry's
        // test holds the rule to reading no file's tokens on it.
        Case {
            name: "a letter in a file of Unicode's the register holds not byte for byte",
            files: &[
                (
                    "crates/atomos-terminal-text/data/character-database/emoji-data.txt",
                    "# \u{e9}\n",
                ),
                (PINNED, REGISTER),
            ],
            links: &[],
        },
        Case {
            name: "a letter in a file of Unicode's the register names not",
            files: &[
                (
                    "crates/atomos-terminal-text/data/character-database/Scripts.txt",
                    "# \u{e9}\n",
                ),
                (PINNED, REGISTER),
            ],
            links: &[],
        },
        Case {
            name: "a letter of another language in a Rust source",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "//! The caf\u{e9}'s menu.\npub fn menu() {}\n",
            )],
            links: &[],
        },
        Case {
            name: "a mark of direction unescaped in a golden of Pango's positions",
            files: &[(
                "crates/atomos-desktop-testkit/tests/golden/positions/fa.txt",
                "S \u{5e9}\u{200f}\n",
            )],
            links: &[],
        },
    ],
    passers: &[Case {
        name: "English, typography, symbols, a catalogue's letters and marks, a proper name's \
               place, Unicode's files the register pins byte for byte, a golden of Pango's \
               positions' letters and its corpus's, and what is no text",
        files: &[
            (
                "notes.txt",
                "English -- \u{201c}quoted\u{201d}, 2\u{3c0}r, 5 \u{b5}s.\n",
            ),
            (
                "crates/atomos-alpha/po/fa.po",
                "msgstr \"\u{5e9}\u{5dc}\u{5d5}\u{5dd}\u{200c}\u{200f}\"\n",
            ),
            (
                "crates/atomos-config/data/iso3166.tab",
                "AX\t\u{c5}land Islands\n",
            ),
            (
                "crates/atomos-wayland-protocols/protocols/xdg-shell.xml",
                "<copyright>H\u{f8}gsberg</copyright>\n",
            ),
            (
                "crates/atomos-terminal-text/data/character-database/NormalizationTest.txt",
                "00C0;00C0;0041 0300;00C0;0041 0300; # (\u{c0}; \u{c0}; A\u{300}; \u{c0}; \
                 A\u{300}; ) LATIN CAPITAL LETTER A WITH GRAVE\n",
            ),
            (
                "crates/atomos-terminal-text/data/character-database/SpecialCasing.txt",
                "# The German sharp s (\u{df}, also called es-zed) is special:\n",
            ),
            (PINNED, REGISTER),
            (
                "crates/atomos-desktop-testkit/tests/golden/positions/de.txt",
                "S gel\u{f6}scht\n",
            ),
            (
                "crates/atomos-desktop-testkit/tests/fixtures/positions/de.txt",
                "360\tgel\u{f6}scht\n",
            ),
            ("images/layer.bin", "\0caf\u{e9}"),
            ("empty.txt", "\n\n"),
        ],
        links: &[],
    }],
};

#[cfg(test)]
mod tests {
    use super::{PINNED, REGISTER, RULE, check, checked, is_allowed, matches, pinned};
    use crate::Tree;

    /// Verifies: REQ-CI-46. Technique: partition. Oracle: specification
    /// (CONTRIBUTING §1).
    /// Each fault is said with the lines it is on, three at most; a fuzz
    /// entry that is no UTF-8 is a parser's input, and passes, as a PDF
    /// file's binary comment does.
    #[test]
    fn each_fault_is_said_with_its_first_lines() {
        let mut tree = Tree::new();
        tree.insert("latin1.txt", b"caf\xe9\nok\n\xff\n".to_vec());
        tree.insert("fuzz/corpus/read_x/raw", b"\xff\xfe".to_vec());
        tree.insert(
            "crates/atomos-x/tests/fixtures/binary.pdf",
            b"%PDF-1.7\n%\xbf\xf7\xa2\xfe\n".to_vec(),
        );
        tree.insert("many.md", "\u{e9}\n\u{e9}\n\u{e9}\n\u{e9}\n");
        let said: Vec<String> = check(&tree).iter().map(ToString::to_string).collect();
        assert_eq!(
            said,
            [
                "latin1.txt:1:0: is not UTF-8: write it in UTF-8; what another encoding holds no \
                 check reads (line(s) 1 3) (C-LANGUAGE-1, §1)",
                "many.md:1:0: contains non-ASCII letters, \"\u{e9}\": rewrite the passage in \
                 English (no exempt path) (line(s) 1 2 3) (C-LANGUAGE-1, §1)",
            ]
        );
        let unseen: Vec<String> = (RULE.check)(&RULE.breakers[1].tree())
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            unseen,
            [
                "notes.txt:1:0: contains an invisible formatting character: remove it; if it was \
              meant, write what it means in words (line(s) 1) (C-LANGUAGE-1, §1)"
            ]
        );
    }

    /// Verifies: REQ-CI-46. Technique: partition (a row held as published,
    /// one held otherwise, one of a path beyond the directory; a tree
    /// without the register; the register's place). Oracle: specification
    /// (decision 0397: a file of the database pinned byte for byte is
    /// Unicode's text).
    #[test]
    fn the_register_pins_the_files_it_holds_byte_for_byte_and_no_other() {
        let mut tree = Tree::new();
        tree.insert(PINNED, REGISTER);
        let directory = crate::character_database::DIRECTORY;
        assert_eq!(PINNED, format!("{directory}sources.tsv"));
        assert_eq!(
            pinned(&tree).into_iter().collect::<Vec<_>>(),
            [
                format!("{directory}NormalizationTest.txt"),
                format!("{directory}SpecialCasing.txt")
            ]
        );
        assert_eq!(pinned(&Tree::new()).len(), 0, "no register, no file");
    }

    /// Verifies: REQ-CI-46. Technique: fault-injection. Oracle: specification
    /// (defect D8: a check that cannot look never passes).
    #[test]
    fn an_expression_refused_is_a_finding() {
        let mut tree = Tree::new();
        tree.insert("notes.txt", "caf\u{e9}\n");
        let refused = checked(&tree, ["(", super::UNMARKED, "["]);
        assert_eq!(refused.len(), 2, "{refused:?}");
        assert!(
            refused[0]
                .message
                .starts_with("the expression ( is refused, so nothing is looked for"),
            "{}",
            refused[0]
        );
        assert_eq!(refused[0].path, "crates/atomos-conformance/src/language.rs");
    }

    /// Verifies: REQ-CI-46. Technique: boundary. Oracle: specification
    /// (the shell's `[[ == ]]`, whose `*` matches any text, the slash too).
    #[test]
    fn a_pattern_s_star_stands_for_any_text_the_slash_too() {
        assert!(matches(
            "crates/atomos-*/po/*.po",
            "crates/atomos-a/po/de.po"
        ));
        assert!(matches(
            "crates/atomos-*/po/*.po",
            "crates/atomos-a/b/po/x/de.po"
        ));
        assert!(matches("a*", "a\u{e9}"));
        assert!(!matches("crates/atomos-*/po/*.po", "crates/other/po/de.po"));
        assert!(!matches("exact", "exactly"));
    }

    /// Verifies: REQ-CI-46, roadmap M3.82. Technique: partition (each
    /// pattern; a crate flat, under a flat domain, under a component; a
    /// crate no pattern names; a file of no crate). Oracle: specification
    /// (the places a catalogue, an attribution, the protocols' XML and
    /// the Pango goldens lie in a crate, wherever the crate is; Unicode's
    /// files are the register's, not a place's).
    /// A file is not English by definition by where it lies in its crate,
    /// the same before the move and after it.
    #[test]
    fn a_place_not_english_by_definition_is_read_within_its_crate() {
        for directory in ["crates", "crates/foundation", "crates/desktop/apps/clocks"] {
            for (within, allowed) in [
                ("atomos-a/po/de.po", true),
                ("atomos-a/tests/fixtures/translation/de.po", true),
                ("atomos-a/ATTRIBUTION.md", true),
                ("atomos-wayland-protocols/protocols/a.xml", true),
                ("atomos-trusted-list/tests/fixtures/lists/el.xml", true),
                ("atomos-trusted-list/tests/fixtures/el.xml", false),
                (
                    "atomos-terminal-text/data/character-database/NormalizationTest.txt",
                    false,
                ),
                ("atomos-a/protocols/a.xml", false),
                ("atomos-a/src/de.po", false),
                ("other/po/de.po", false),
            ] {
                let path = format!("{directory}/{within}");
                assert_eq!(is_allowed(&path), allowed, "{path}");
            }
        }
        assert!(is_allowed("crates/atomos-config/data/iso3166.tab"));
        assert!(!is_allowed("docs/po/de.po"));
    }
}
