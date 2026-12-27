// SPDX-License-Identifier: Apache-2.0

//! The text stack's libraries are of the tree's one version of Unicode
//! (decision 0205): every property each of them reads gives every code
//! point the value the tree's Unicode Character Database gives it. The
//! database is `atomos-terminal-text`'s; its one generator
//! (`atomos_conformance::character_database::properties`, held to it byte
//! for byte by the lint stage) makes of it the table these tests read,
//! `fixtures/character-database/properties.tsv`: for each property, the
//! runs of code points of one value, each value by its short name.
//!
//! A library is compared over the whole code space, and a difference is
//! said as the runs of code points that differ, with both values: a
//! library of another version of Unicode fails here the day it is taken in.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::OnceLock;

use icu_properties::props::{
    BidiClass, BidiMirroringGlyph, BidiPairedBracketType, CanonicalCombiningClass, EastAsianWidth,
    Emoji, EmojiComponent, EmojiModifier, EmojiModifierBase, EmojiPresentation, EnumeratedProperty,
    ExtendedPictographic, GeneralCategory, GraphemeClusterBreak, IndicConjunctBreak,
    IndicSyllabicCategory, JoiningGroup, JoiningType, LineBreak, NamedEnumeratedProperty, Script,
    SentenceBreak, VerticalOrientation, WordBreak,
};
use icu_properties::script::ScriptWithExtensions;
use icu_properties::{CodePointMapData, CodePointSetData, PropertyNamesShort};
use unicode_bidi::data_source::{BidiDataSource, BidiMatchedOpeningBracket};

/// A bracket's pair as unicode-bidi's source gives it -- its opening
/// bracket and whether it opens -- in a form that compares.
fn pair(bracket: Option<BidiMatchedOpeningBracket>) -> Option<(char, bool)> {
    bracket.map(|bracket| (bracket.opening, bracket.is_open))
}

/// The highest code point.
const LAST: u32 = 0x10_ffff;

/// The table the database makes: its version, and each property's runs,
/// where each begins and its value, in order.
struct Table {
    /// The version of the database.
    version: String,
    /// The runs of each property, by its short name.
    runs: BTreeMap<String, Vec<(u32, String)>>,
}

/// The table, read once.
fn table() -> &'static Table {
    static TABLE: OnceLock<Table> = OnceLock::new();
    TABLE.get_or_init(|| {
        let text = include_str!("fixtures/character-database/properties.tsv");
        let mut table = Table {
            version: String::new(),
            runs: BTreeMap::new(),
        };
        for line in text.lines().filter(|line| !line.starts_with('#')) {
            let fields: Vec<&str> = line.split('\t').collect();
            match fields[..] {
                ["version", version] => version.clone_into(&mut table.version),
                [property, start, value] => {
                    table.runs.entry(property.to_owned()).or_default().push((
                        u32::from_str_radix(start, 16).expect("a code point"),
                        value.to_owned(),
                    ));
                }
                _ => panic!("a line of the table: {line:?}"),
            }
        }
        table
    })
}

/// Every code point whose value of `property` by `library` is not the
/// table's, as runs of consecutive code points of one pair of values:
/// the first, the last, the table's value and the library's.
fn differences<'a>(
    property: &str,
    library: impl Fn(u32) -> Cow<'a, str>,
) -> Vec<(String, String, String, String)> {
    let runs = &table().runs[property];
    let mut differing: Vec<(u32, u32, String, String)> = Vec::new();
    let mut at = 0;
    for code in 0..=LAST {
        while runs.get(at + 1).is_some_and(|(start, _)| *start <= code) {
            at += 1;
        }
        let expected = runs[at].1.as_str();
        let found = library(code);
        if found == expected {
            continue;
        }
        match differing.last_mut() {
            Some((_, last, held, said))
                if *last + 1 == code && held == expected && *said == found =>
            {
                *last = code;
            }
            _ => differing.push((code, code, expected.to_owned(), found.into_owned())),
        }
    }
    differing
        .into_iter()
        .map(|(first, last, held, said)| {
            (
                format!("U+{first:04X}"),
                format!("U+{last:04X}"),
                held,
                said,
            )
        })
        .collect()
}

/// The short name of `code`'s value of the enumerated property `P` by
/// ICU4X's compiled data.
fn named<P: EnumeratedProperty + NamedEnumeratedProperty>(code: u32) -> Cow<'static, str> {
    let value = CodePointMapData::<P>::new().get32(code);
    Cow::Borrowed(
        PropertyNamesShort::<P>::new()
            .get(value)
            .unwrap_or("(unnamed)"),
    )
}

/// `code`'s value of the binary property `P` by ICU4X's compiled data:
/// `Y` or `N`.
fn binary<P: icu_properties::props::BinaryProperty>(code: u32) -> Cow<'static, str> {
    Cow::Borrowed(if CodePointSetData::new::<P>().contains32(code) {
        "Y"
    } else {
        "N"
    })
}

/// A code point as the table writes one.
fn written(code: Option<char>) -> Cow<'static, str> {
    code.map_or(Cow::Borrowed("<none>"), |code| {
        Cow::Owned(format!("{:04X}", u32::from(code)))
    })
}

/// Verifies: REQ-TEXT-1. Technique: specification-based (one version of
/// Unicode in the tree, decision 0205). Oracle: reference (the version
/// `unicode-normalization`'s tables are of, to which the width table and
/// the case folding are held).
#[test]
fn the_table_is_of_the_tree_s_one_version_of_unicode() {
    let (major, minor, update) = unicode_normalization::UNICODE_VERSION;
    assert_eq!(table().version, format!("{major}.{minor}.{update}"));
    assert_eq!(
        table().runs.len(),
        28,
        "every property the text stack's libraries read"
    );
}

/// Verifies: REQ-TEXT-1. Technique: exhaustive (every code point, each
/// enumerated property ICU4X's segmenters and its properties read).
/// Oracle: reference (the tree's Unicode Character
/// Database, by its generated table).
#[test]
fn icu4x_gives_every_code_point_the_tree_s_value_of_each_enumerated_property() {
    let none = Vec::<(String, String, String, String)>::new();
    assert_eq!(
        differences("gc", named::<GeneralCategory>),
        none,
        "General_Category"
    );
    assert_eq!(differences("sc", named::<Script>), none, "Script");
    assert_eq!(differences("lb", named::<LineBreak>), none, "Line_Break");
    assert_eq!(
        differences("GCB", named::<GraphemeClusterBreak>),
        none,
        "Grapheme_Cluster_Break"
    );
    assert_eq!(
        differences("InCB", named::<IndicConjunctBreak>),
        none,
        "Indic_Conjunct_Break"
    );
    assert_eq!(differences("WB", named::<WordBreak>), none, "Word_Break");
    assert_eq!(
        differences("SB", named::<SentenceBreak>),
        none,
        "Sentence_Break"
    );
    assert_eq!(
        differences("ea", named::<EastAsianWidth>),
        none,
        "East_Asian_Width"
    );
    assert_eq!(differences("bc", named::<BidiClass>), none, "Bidi_Class");
    assert_eq!(
        differences("jt", named::<JoiningType>),
        none,
        "Joining_Type"
    );
    assert_eq!(
        differences("jg", named::<JoiningGroup>),
        none,
        "Joining_Group"
    );
    assert_eq!(
        differences("InSC", named::<IndicSyllabicCategory>),
        none,
        "Indic_Syllabic_Category"
    );
    assert_eq!(
        differences("vo", named::<VerticalOrientation>),
        none,
        "Vertical_Orientation"
    );
}

/// Verifies: REQ-TEXT-1. Technique: exhaustive (every code point, each
/// property of more than one value or of code points: `Script_Extensions`,
/// `Bidi_Paired_Bracket`, `Bidi_Paired_Bracket_Type`, `Bidi_Mirroring_Glyph`).
/// Oracle: reference (the tree's database, by its table).
#[test]
fn icu4x_gives_every_code_point_the_tree_s_scripts_brackets_and_mirrors() {
    let none = Vec::<(String, String, String, String)>::new();
    let extensions = ScriptWithExtensions::new();
    let scripts = PropertyNamesShort::<Script>::new();
    let sorted = |names: &str| {
        let mut names: Vec<&str> = names.split(' ').collect();
        names.sort_unstable();
        names.join(" ")
    };
    // The table writes a value's scripts in the database's order: each
    // value by its scripts sorted, which the library's are compared in.
    let held: BTreeMap<String, String> = table().runs["scx"]
        .iter()
        .map(|(_, value)| (sorted(value), value.clone()))
        .collect();
    let found = differences("scx", |code| {
        let mut names: Vec<&str> = extensions
            .get_script_extensions_val32(code)
            .iter()
            .map(|script| scripts.get(script).unwrap_or("(unnamed)"))
            .collect();
        names.sort_unstable();
        let names = names.join(" ");
        Cow::Owned(held.get(&names).cloned().unwrap_or(names))
    });
    assert_eq!(found, none, "Script_Extensions");
    let glyph = |code| CodePointMapData::<BidiMirroringGlyph>::new().get32(code);
    let found = differences("bpt", |code| {
        Cow::Borrowed(match glyph(code).paired_bracket_type {
            BidiPairedBracketType::Open => "o",
            BidiPairedBracketType::Close => "c",
            _ => "n",
        })
    });
    assert_eq!(found, none, "Bidi_Paired_Bracket_Type");
    let found = differences("bpb", |code| {
        let glyph = glyph(code);
        written(
            (glyph.paired_bracket_type != BidiPairedBracketType::None)
                .then_some(glyph.mirroring_glyph)
                .flatten(),
        )
    });
    assert_eq!(found, none, "Bidi_Paired_Bracket");
    let found = differences("bmg", |code| written(glyph(code).mirroring_glyph));
    assert_eq!(found, none, "Bidi_Mirroring_Glyph");
}

/// Verifies: REQ-TEXT-1. Technique: exhaustive (every code point, each
/// binary property of emoji the segmenters and the shaper read). Oracle:
/// reference (the tree's `emoji-data.txt`, by its table).
#[test]
fn icu4x_gives_every_code_point_the_tree_s_emoji_properties() {
    let none = Vec::<(String, String, String, String)>::new();
    assert_eq!(differences("Emoji", binary::<Emoji>), none, "Emoji");
    assert_eq!(
        differences("EPres", binary::<EmojiPresentation>),
        none,
        "Emoji_Presentation"
    );
    assert_eq!(
        differences("EMod", binary::<EmojiModifier>),
        none,
        "Emoji_Modifier"
    );
    assert_eq!(
        differences("EBase", binary::<EmojiModifierBase>),
        none,
        "Emoji_Modifier_Base"
    );
    assert_eq!(
        differences("EComp", binary::<EmojiComponent>),
        none,
        "Emoji_Component"
    );
    assert_eq!(
        differences("ExtPict", binary::<ExtendedPictographic>),
        none,
        "Extended_Pictographic"
    );
}

/// Verifies: REQ-TEXT-1. Technique: exhaustive (every code point). Oracle:
/// reference (the tree's `Scripts.txt`, by its table): harfrust's own
/// table, which it itemises runs by, is the tree's.
#[test]
fn harfrust_gives_every_code_point_the_tree_s_script() {
    let found = differences("sc", |code| {
        Cow::Owned(harfrust::unicode::script(code).tag().to_string())
    });
    assert_eq!(found, Vec::<(String, String, String, String)>::new());
}

/// Verifies: REQ-TEXT-2. Technique: exhaustive (every code point). Oracle:
/// reference (the tree's `DerivedBidiClass.txt`, by its table).
#[test]
fn the_algorithm_s_data_source_gives_every_character_the_tree_s_class() {
    let source = atomos_text::bidirectional::Properties;
    let found = differences("bc", |code| {
        Cow::Owned(char::from_u32(code).map_or_else(
            || "L".to_owned(),
            |character| format!("{:?}", source.bidi_class(character)),
        ))
    });
    // A surrogate is no character: the table gives it L, as UAX #9 does.
    assert_eq!(found, Vec::<(String, String, String, String)>::new());
}

/// unicode-bidi's own pairs, of its Unicode 16 tables: a source that gives
/// the classes alone, so that the trait's own bracket data answers.
struct Own;

impl BidiDataSource for Own {
    fn bidi_class(&self, character: char) -> unicode_bidi::BidiClass {
        atomos_text::bidirectional::Properties.bidi_class(character)
    }
}

/// The brackets Unicode added after 16.0.0, the version of unicode-bidi's
/// own pairs: `BidiBrackets.txt` of 16.0.0 against 18.0.0's, which adds
/// LEFT and RIGHT PARENTHESIS WITH MIDDLE RING and changes no other line.
const ADDED: [char; 2] = ['\u{2e62}', '\u{2e63}'];

/// Verifies: REQ-TEXT-2. Technique: exhaustive (every character), with
/// the one pair of canonically equivalent brackets (U+2329 and U+232A).
/// Oracle: reference (the tree's `BidiBrackets.txt`, by its table) and
/// differential (unicode-bidi's own pairs, of Unicode 16, which pair every
/// bracket alike but the two added since, which they know not).
#[test]
fn the_algorithm_s_data_source_pairs_every_bracket_as_the_tree_does() {
    let source = atomos_text::bidirectional::Properties;
    let kinds = &table().runs["bpt"];
    let pairs = &table().runs["bpb"];
    let value = |runs: &[(u32, String)], code: u32| {
        let after = runs.partition_point(|(start, _)| *start <= code);
        runs[after - 1].1.clone()
    };
    let mut brackets = 0;
    for character in (0..=LAST).filter_map(char::from_u32) {
        let code = u32::from(character);
        let found = pair(source.bidi_matched_opening_bracket(character));
        let own = pair(Own.bidi_matched_opening_bracket(character));
        if ADDED.contains(&character) {
            assert_eq!(own, None, "U+{code:04X} is newer than unicode-bidi's pairs");
        } else {
            assert_eq!(found, own, "U+{code:04X} as unicode-bidi pairs it");
        }
        let opening = match value(kinds, code).as_str() {
            "o" => character,
            "c" => char::from_u32(u32::from_str_radix(&value(pairs, code), 16).expect("a pair"))
                .expect("a character"),
            _ => {
                assert_eq!(found, None, "U+{code:04X} is no bracket");
                continue;
            }
        };
        brackets += 1;
        // Compared in its canonical form (BD16): the table's own
        // decomposition, U+2329's U+3008.
        let canonical = value(&table().runs["NFD"], u32::from(opening));
        let opening = if canonical == SAME {
            opening
        } else {
            char::from_u32(u32::from_str_radix(&canonical, 16).expect("one code point"))
                .expect("a character")
        };
        assert_eq!(
            found,
            Some((opening, value(kinds, code) == "o")),
            "U+{code:04X}"
        );
    }
    assert_eq!(brackets, 130, "the brackets of BidiBrackets.txt");
}

/// What the table writes for a normal form that is the character itself.
const SAME: &str = "<same>";

/// A normal form of `code` as the table writes it: [`SAME`] where it is
/// `code` alone, else its code points apart by spaces.
fn form(code: u32, parts: &[u32]) -> Cow<'static, str> {
    if parts == [code] {
        return Cow::Borrowed(SAME);
    }
    let written: Vec<String> = parts.iter().map(|part| format!("{part:04X}")).collect();
    Cow::Owned(written.join(" "))
}

/// Verifies: REQ-TEXT-1. Technique: exhaustive (every code point). Oracle:
/// reference (the tree's `DerivedCombiningClass.txt`, by its table):
/// ICU4X's compiled data, unicode-normalization's tables and harfrust's
/// own, each of which reorders marks by it.
#[test]
fn every_library_gives_every_code_point_the_tree_s_combining_class() {
    let none = Vec::<(String, String, String, String)>::new();
    let icu4x = CodePointMapData::<CanonicalCombiningClass>::new();
    assert_eq!(
        differences("ccc", |code| Cow::Owned(icu4x.get32(code).0.to_string())),
        none,
        "ICU4X"
    );
    // A surrogate is no character: the table gives it class 0.
    assert_eq!(
        differences("ccc", |code| Cow::Owned(
            char::from_u32(code)
                .map_or(0, unicode_normalization::char::canonical_combining_class)
                .to_string()
        )),
        none,
        "unicode-normalization"
    );
    assert_eq!(
        differences("ccc", |code| Cow::Owned(
            harfrust::unicode::combining_class(code).to_string()
        )),
        none,
        "harfrust"
    );
}

/// `code`'s whole canonical decomposition by harfrust's steps of one.
fn decomposed(code: u32) -> Vec<u32> {
    match harfrust::unicode::decompose(code) {
        Some(harfrust::unicode::Decomposed::Singleton(one)) => decomposed(one),
        Some(harfrust::unicode::Decomposed::Pair(first, second)) => {
            let mut parts = decomposed(first);
            parts.extend(decomposed(second));
            parts
        }
        None => vec![code],
    }
}

/// UAX #15's canonical composition of `parts` (section 3.11, D117) by
/// harfrust's classes and pairs: each character joined to the last starter
/// where nothing between blocks it.
fn recomposed(parts: &[u32]) -> Vec<u32> {
    let mut composed: Vec<u32> = Vec::new();
    let mut starter: Option<usize> = None;
    let mut last: Option<u8> = None;
    for &part in parts {
        let class = harfrust::unicode::combining_class(part);
        let blocked = last.is_some_and(|last| last == 0 || last >= class);
        if let Some(at) = starter.filter(|_| !blocked)
            && let Some(joined) = harfrust::unicode::compose(composed[at], part)
        {
            composed[at] = joined;
            continue;
        }
        if class == 0 {
            starter = Some(composed.len());
            last = None;
        } else {
            last = Some(class);
        }
        composed.push(part);
    }
    composed
}

/// Verifies: REQ-TEXT-1. Technique: exhaustive (every code point). Oracle:
/// reference (the tree's `NormalizationTest.txt`, its first part, by the
/// table: each character's normal form D): unicode-normalization's
/// canonical decomposition, which atomos-text compares brackets by, and its
/// NFD, and harfrust's steps of one, followed to their end.
#[test]
fn every_library_decomposes_every_code_point_as_the_tree_does() {
    let none = Vec::<(String, String, String, String)>::new();
    // A surrogate is no character: the table gives it itself.
    let by_character = |code: u32, decompose: &dyn Fn(char) -> Vec<u32>| {
        char::from_u32(code).map_or(Cow::Borrowed(SAME), |character| {
            form(code, &decompose(character))
        })
    };
    assert_eq!(
        differences("NFD", |code| by_character(code, &|character| {
            let mut parts = Vec::new();
            unicode_normalization::char::decompose_canonical(character, |part| {
                parts.push(u32::from(part));
            });
            parts
        })),
        none,
        "unicode-normalization's canonical decomposition"
    );
    assert_eq!(
        differences("NFD", |code| by_character(code, &|character| {
            use unicode_normalization::UnicodeNormalization as _;
            std::iter::once(character).nfd().map(u32::from).collect()
        })),
        none,
        "unicode-normalization's NFD"
    );
    assert_eq!(
        differences("NFD", |code| form(code, &decomposed(code))),
        none,
        "harfrust"
    );
}

/// Verifies: REQ-TEXT-1. Technique: exhaustive (every code point). Oracle:
/// reference (the tree's `NormalizationTest.txt`, its first part, by the
/// table: each character's normal form C): unicode-normalization's NFC,
/// and harfrust's composition of pairs with its classes, which the shaper
/// composes marks by.
#[test]
fn every_library_composes_every_code_point_as_the_tree_does() {
    use unicode_normalization::UnicodeNormalization as _;
    let none = Vec::<(String, String, String, String)>::new();
    // A surrogate is no character: the table gives it itself.
    assert_eq!(
        differences("NFC", |code| char::from_u32(code).map_or(
            Cow::Borrowed(SAME),
            |character| form(
                code,
                &std::iter::once(character)
                    .nfc()
                    .map(u32::from)
                    .collect::<Vec<_>>()
            )
        )),
        none,
        "unicode-normalization"
    );
    assert_eq!(
        differences("NFC", |code| form(code, &recomposed(&decomposed(code)))),
        none,
        "harfrust"
    );
}

/// Verifies: REQ-TEXT-1. Technique: exhaustive (every code point). Oracle:
/// reference (the tree's `DerivedCoreProperties.txt`, by its table):
/// unicode-ident's own tables, by which the compiler's parser of every
/// procedural macro beneath the text stack reads an identifier.
#[test]
fn unicode_ident_gives_every_code_point_the_tree_s_identifier_properties() {
    let none = Vec::<(String, String, String, String)>::new();
    let yes = |holds: bool| Cow::Borrowed(if holds { "Y" } else { "N" });
    // A surrogate is no character, and starts or continues no identifier.
    assert_eq!(
        differences("XIDS", |code| yes(
            char::from_u32(code).is_some_and(unicode_ident::is_xid_start)
        )),
        none,
        "XID_Start"
    );
    assert_eq!(
        differences("XIDC", |code| yes(
            char::from_u32(code).is_some_and(unicode_ident::is_xid_continue)
        )),
        none,
        "XID_Continue"
    );
}
