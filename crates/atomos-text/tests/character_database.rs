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

mod common;

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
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
use icu_segmenter::provider::{Baked, SegmenterStateMachine};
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

/// Each code point's value of `property` by the table, as an index into
/// the property's values in the order they are first met: a column of the
/// whole code space, made in one pass over its runs.
fn column(property: &str) -> (Vec<u16>, Vec<String>) {
    let runs = &table().runs[property];
    let mut names: Vec<String> = Vec::new();
    let mut values = Vec::with_capacity(0x11_0000);
    for (at, (start, value)) in runs.iter().enumerate() {
        let end = runs.get(at + 1).map_or(LAST + 1, |(next, _)| *next);
        let index = names
            .iter()
            .position(|name| name == value)
            .unwrap_or_else(|| {
                names.push(value.clone());
                names.len() - 1
            });
        let index = u16::try_from(index).expect("fewer values than u16 holds");
        values.extend((*start..end).map(|_| index));
    }
    assert_eq!(values.len(), 0x11_0000, "{property} covers the code space");
    (values, names)
}

/// The classes of a segmenter's states no text tells apart: states of one
/// label -- whether and how they accept, and the lookahead they record --
/// whose transitions on every symbol lead to states of one class, found
/// by refining the partition by labels until it holds (Moore's
/// minimisation). The trash state, where no transition leads on, is a
/// class of its own.
fn state_classes(machine: &SegmenterStateMachine<'_>) -> Vec<usize> {
    let states = machine.states.len();
    let transitions: Vec<u8> = machine.transitions.iter().collect();
    let symbols = transitions.len() / states;
    let target = |state: usize, symbol: usize| -> usize {
        transitions
            .get(state + symbol * states)
            .map_or(states, |&next| usize::from(next).min(states))
    };
    let labels: Vec<String> = machine
        .states
        .iter()
        .map(|label| format!("{label:?}"))
        .chain(std::iter::once("trash".to_owned()))
        .collect();
    let mut classes = number(&labels);
    loop {
        let signatures: Vec<(usize, Vec<usize>)> = (0..=states)
            .map(|state| {
                let next = (0..symbols)
                    .map(|symbol| {
                        if state == states {
                            classes[states]
                        } else {
                            classes[target(state, symbol)]
                        }
                    })
                    .collect();
                (classes[state], next)
            })
            .collect();
        let refined = number(&signatures);
        if refined.iter().max() == classes.iter().max() {
            return refined;
        }
        classes = refined;
    }
}

/// Each item's index among the distinct items, in the order first met.
fn number<T: PartialEq>(items: &[T]) -> Vec<usize> {
    let mut seen: Vec<&T> = Vec::new();
    items
        .iter()
        .map(|item| {
            seen.iter()
                .position(|other| *other == item)
                .unwrap_or_else(|| {
                    seen.push(item);
                    seen.len() - 1
                })
        })
        .collect()
}

/// What a segmenter's machine does with each code point: the class of its
/// symbol -- symbols that lead from every state to states of one class
/// ([`state_classes`]) are one class, as no text tells them apart, those
/// past the machine's table one with no transition at all -- and the
/// script whose dictionary a run of it goes to, if any.
fn behaviours(machine: &SegmenterStateMachine<'_>) -> Vec<(usize, String)> {
    let states = machine.states.len();
    let transitions: Vec<u8> = machine.transitions.iter().collect();
    let symbols = transitions.len() / states;
    let classes = state_classes(machine);
    // A symbol past the table has no transition from any state, as the
    // machine reads one: the trash state's.
    let column = |symbol: usize| -> Vec<usize> {
        (0..states)
            .map(|state| {
                let next = if symbol < symbols {
                    transitions
                        .get(state + symbol * states)
                        .map_or(states, |&next| usize::from(next).min(states))
                } else {
                    states
                };
                classes[next]
            })
            .collect()
    };
    let columns: Vec<Vec<usize>> = (0..=symbols).map(column).collect();
    let class = |symbol: u8| {
        let symbol = usize::from(symbol).min(symbols);
        columns
            .iter()
            .position(|other| *other == columns[symbol])
            .unwrap_or(symbol)
    };
    (0..=LAST)
        .map(|code| {
            let symbol = machine.symbols.get32(code);
            if let Some(pseudo) = symbol.checked_sub(machine.pseudo_symbol_shift) {
                let (symbol, script) = machine
                    .pseudo_symbol_map
                    .get(usize::from(pseudo))
                    .expect("a pseudo symbol of the map");
                (class(symbol), format!("{script:?}"))
            } else {
                (class(symbol), "None".to_owned())
            }
        })
        .collect()
}

/// A reduction of a property's value to what a machine's rules tell apart.
type Reduce = dyn Fn(&str) -> String + Sync;

/// The tuples of the table's values that no one of `behaviours` answers:
/// for each tuple of `properties` some code points share, the behaviours
/// they get, when more than one, with a code point of each. Empty, every
/// code point the machine tells apart from another differs in a property
/// its rules read, by the tree's values: a code point of another version's
/// value is answered as the code points of that value are, apart from
/// those of its value in the tree. Beside them, the code points whose
/// tuple no other has, which no other answers for, in order.
fn disagreements(
    behaviours: &[(usize, String)],
    properties: &[(&str, &Reduce)],
) -> (Vec<String>, Vec<u32>) {
    let columns: Vec<(Vec<u16>, Vec<String>)> = properties
        .iter()
        .map(|(name, _)| {
            if *name == DOTTED_CIRCLE {
                (Vec::new(), Vec::new())
            } else {
                column(name)
            }
        })
        .collect();
    let mut by_tuple: BTreeMap<Vec<String>, BTreeMap<(usize, String), u32>> = BTreeMap::new();
    let mut members: BTreeMap<Vec<String>, (usize, u32)> = BTreeMap::new();
    for code in 0..=LAST {
        let at = usize::try_from(code).expect("a code point is an index");
        let tuple: Vec<String> = properties
            .iter()
            .zip(&columns)
            .map(|((name, reduce), (values, names))| {
                if *name == DOTTED_CIRCLE {
                    (code == 0x25cc).to_string()
                } else {
                    reduce(&names[usize::from(values[at])])
                }
            })
            .collect();
        by_tuple
            .entry(tuple.clone())
            .or_default()
            .entry(behaviours[at].clone())
            .or_insert(code);
        let member = members.entry(tuple).or_insert((0, code));
        member.0 += 1;
    }
    let differing = by_tuple
        .iter()
        .filter(|(_, answers)| answers.len() > 1)
        .map(|(tuple, answers)| {
            let each: Vec<String> = answers
                .iter()
                .map(|((class, script), code)| format!("{class}/{script} at U+{code:04X}"))
                .collect();
            format!("{}: {}", tuple.join(","), each.join("; "))
        })
        .collect();
    let mut alone: Vec<u32> = members
        .values()
        .filter(|&&(count, _)| count == 1)
        .map(|&(_, code)| code)
        .collect();
    alone.sort_unstable();
    (differing, alone)
}

/// A property's value as it is.
fn whole(value: &str) -> String {
    value.to_owned()
}

/// A script as the segmenters tell scripts apart: those whose runs go to a
/// dictionary -- Thai, Lao, Khmer, Myanmar, and Chinese and Japanese --
/// Hangul, and any other.
fn dictionary_script(value: &str) -> String {
    match value {
        "Thai" | "Laoo" | "Khmr" | "Mymr" | "Hani" | "Hira" | "Kana" | "Hang" => value.to_owned(),
        _ => "other".to_owned(),
    }
}

/// A general category as UAX #14 reads it: a mark (LB1's `SA` of `Mn` or
/// `Mc`), an initial or a final quotation mark (`LB15a`, `LB15b`), an
/// unassigned code point (`LB30b`), or any other.
fn line_category(value: &str) -> String {
    match value {
        "Mn" | "Mc" | "Pi" | "Pf" | "Cn" => value.to_owned(),
        _ => "other".to_owned(),
    }
}

/// An East Asian width as UAX #14 reads it: East Asian (`F`, `W`, `H`;
/// `LB19a`, LB30) or not.
fn east_asian(value: &str) -> String {
    match value {
        "F" | "W" | "H" => "East Asian".to_owned(),
        _ => "other".to_owned(),
    }
}

/// What stands in a machine's tuple for DOTTED CIRCLE, which UAX #14's
/// rule `LB28a` names by itself: no property tells it apart.
const DOTTED_CIRCLE: &str = "U+25CC";

/// The version of ICU4X whose compiled machines these tests read: its
/// `SegmenterStateMachine`, a transition at `state + symbol * states`,
/// pseudo symbols from `pseudo_symbol_shift` on, read through the compiled
/// data's constants ICU4X's documentation hides (decision 0426, point 1).
const ICU4X: &str = "2.4.0";

/// One of ICU4X's four machines: the property it is of, the behaviour of
/// every code point, the properties its rules read, each reduced to what
/// they tell apart, and Unicode's conformance file of its rules.
struct Machine {
    /// The property the machine is of.
    property: &'static str,
    /// What the machine does with each code point ([`behaviours`]).
    behaviours: Vec<(usize, String)>,
    /// The properties its rules read.
    reads: Vec<(&'static str, &'static Reduce)>,
    /// The conformance file of its rules.
    file: &'static str,
}

/// The four machines of the compiled data, the code points' behaviours
/// read once.
fn machines() -> &'static [Machine] {
    static MACHINES: OnceLock<Vec<Machine>> = OnceLock::new();
    MACHINES.get_or_init(|| {
        // The compiled data's constants, which the segmenters' constructors
        // read and ICU4X's documentation hides (decision 0426, point 1).
        vec![
            Machine {
                property: "Line_Break",
                behaviours: behaviours(Baked::SINGLETON_SEGMENTER_BREAK_LINE_V2),
                reads: vec![
                    ("lb", &whole),
                    ("ea", &east_asian),
                    ("gc", &line_category),
                    ("ExtPict", &whole),
                    (DOTTED_CIRCLE, &whole),
                    ("sc", &dictionary_script),
                ],
                file: "LineBreakTest.txt",
            },
            Machine {
                property: "Grapheme_Cluster_Break",
                behaviours: behaviours(Baked::SINGLETON_SEGMENTER_BREAK_GRAPHEME_CLUSTER_V2),
                reads: vec![("GCB", &whole), ("InCB", &whole), ("ExtPict", &whole)],
                file: "GraphemeBreakTest.txt",
            },
            Machine {
                property: "Word_Break",
                behaviours: behaviours(Baked::SINGLETON_SEGMENTER_BREAK_WORD_V2),
                reads: vec![
                    ("WB", &whole),
                    ("ExtPict", &whole),
                    ("lb", &whole),
                    ("sc", &dictionary_script),
                ],
                file: "WordBreakTest.txt",
            },
            Machine {
                property: "Sentence_Break",
                behaviours: behaviours(Baked::SINGLETON_SEGMENTER_BREAK_SENTENCE_V2),
                reads: vec![("SB", &whole)],
                file: "SentenceBreakTest.txt",
            },
        ]
    })
}

/// The code points whose tuple of the values a machine's rules read no
/// other code point has, by machine, in the order of [`machines`]: the
/// comparison, which holds code points of one tuple alike, holds nothing
/// of them, so each is a character of a case of the machine's conformance
/// file, which holds its answers, or answered as another code point of its
/// value of the machine's property is.
const ALONE: [(&str, &[u32]); 4] = [
    (
        "Line_Break",
        &[
            0x000a, 0x000d, 0x0020, 0x002d, 0x002f, 0x0085, 0x0e4f, 0x0f7f, 0x17d6, 0x17db, 0x200b,
            0x200d, 0x25cc, 0x2763, 0x3000, 0x3035, 0xfe19, 0xfffc, 0x16fe4,
        ],
    ),
    ("Grapheme_Cluster_Break", &[0x000a, 0x000d, 0x200c, 0x200d]),
    (
        "Word_Break",
        &[
            0x000a, 0x000d, 0x0020, 0x0022, 0x0027, 0x002d, 0x002e, 0x002f, 0x0085, 0x00ad, 0x058a,
            0x066c, 0x0e4f, 0x0f7f, 0x17d6, 0x17db, 0x200b, 0x200d, 0x2024, 0x2027, 0x202f, 0x2139,
            0x2763, 0x3035, 0xff07, 0xfffc,
        ],
    ),
    ("Sentence_Break", &[0x000a, 0x000d]),
];

/// The code points of the cases of a conformance file.
fn written_in(file: &str) -> BTreeSet<u32> {
    common::database(file)
        .lines()
        .map(|line| line.split('#').next().unwrap_or_default())
        .flat_map(str::split_whitespace)
        .filter_map(|token| u32::from_str_radix(token, 16).ok())
        .collect()
}

/// Verifies: REQ-TEXT-1. Technique: exhaustive (every code point, through
/// the symbol each of ICU4X's four segmenters' compiled machines reads it
/// as). Oracle: reference (the tree's database, by its table): the
/// machines of UAX #14 and #29 -- `Line_Break`, `Grapheme_Cluster_Break`,
/// `Word_Break` and `Sentence_Break`, with the properties their rules read
/// beside them -- answer every code point as the tree's values make it;
/// a code point whose tuple of values is its own is named in [`ALONE`],
/// and is a character of a case of the machine's conformance file or
/// answered as another code point of its value of the machine's property.
#[test]
fn icu4x_s_segmenters_tell_the_code_points_apart_as_the_tree_s_properties_do() {
    let failed: Vec<String> = machines()
        .iter()
        .zip(ALONE)
        .flat_map(|(machine, (property, named))| {
            assert_eq!(machine.property, property);
            findings(machine, &machine.behaviours, named)
        })
        .collect();
    assert_eq!(failed, Vec::<String>::new());
}

/// What the comparison finds of `behaviours`, a machine's answers to every
/// code point: the tuples of values not answered alike; the code points
/// whose tuple is their own, unless they are `named`; and each of those
/// neither a character of a case of the machine's conformance file nor
/// answered as another code point of its value of the machine's property.
fn findings(machine: &Machine, behaviours: &[(usize, String)], named: &[u32]) -> Vec<String> {
    let property = machine.property;
    let (differing, alone) = disagreements(behaviours, &machine.reads);
    let mut found: Vec<String> = differing
        .iter()
        .map(|tuple| format!("{property}: {tuple}"))
        .collect();
    if alone != named {
        let written: Vec<String> = alone.iter().map(|code| format!("0x{code:04x}")).collect();
        found.push(format!("{property}: alone {}", written.join(", ")));
    }
    let cases = written_in(machine.file);
    let (values, value_names) = column(machine.reads[0].0);
    let index = |code: u32| usize::try_from(code).expect("a code point is an index");
    let value_at = |code: u32| &value_names[usize::from(values[index(code)])];
    for &code in &alone {
        let shared = (0..=LAST).any(|other| {
            other != code
                && value_at(other) == value_at(code)
                && behaviours[index(other)] == behaviours[index(code)]
        });
        if !cases.contains(&code) && !shared {
            found.push(format!(
                "{property}: U+{code:04X} in no case of {}, answered as no other of {}",
                machine.file,
                value_at(code)
            ));
        }
    }
    found
}

/// Verifies: REQ-TEXT-1. Technique: error guessing (two breakers planted:
/// a code point answered as one of another class, and a code point whose
/// tuple is its own answered as none of its value is). Oracle:
/// specification (the comparison): LATIN CAPITAL LETTER A answered as
/// DIGIT ONE is found by its tuple and its code point, and THAI CHARACTER
/// FONGMAN, in no case of `LineBreakTest.txt`, answered as LEFT
/// PARENTHESIS is found by its code point.
#[test]
fn a_code_point_answered_unlike_its_class_is_found() {
    let line = &machines()[0];
    let named = ALONE[0].1;
    assert_eq!(
        findings(line, &line.behaviours, named),
        Vec::<String>::new()
    );
    let mut broken = line.behaviours.clone();
    broken[0x41] = broken[0x31].clone();
    let found = findings(line, &broken, named);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("U+0041"), "{found:?}");
    let mut broken = line.behaviours.clone();
    broken[0x0e4f] = broken[0x28].clone();
    let found = findings(line, &broken, named);
    assert_eq!(
        found,
        ["Line_Break: U+0E4F in no case of LineBreakTest.txt, answered as no other of AL"],
    );
}

/// Verifies: REQ-TEXT-1. Technique: boundary (the version of the lock).
/// Oracle: specification (decision 0426, point 1): the lock holds the
/// version of `icu_segmenter` whose machines these tests read as
/// [`ICU4X`] lays them out; another stops here by name, to be read again.
#[test]
fn the_lock_holds_icu4x_2_4_0_whose_machines_these_tests_read() {
    let path = format!("{}/../../Cargo.lock", env!("CARGO_MANIFEST_DIR"));
    let lock = std::fs::read_to_string(&path).expect(&path);
    let version = lock
        .split("[[package]]")
        .find(|package| package.contains("\nname = \"icu_segmenter\"\n"))
        .and_then(|package| {
            package
                .lines()
                .find_map(|line| line.strip_prefix("version = "))
        })
        .expect("icu_segmenter in the lock");
    assert_eq!(
        version.trim_matches('"'),
        ICU4X,
        "these tests read icu_segmenter's compiled machines as ICU4X {ICU4X} lays them out: \
         read the layout of the new version, then name it"
    );
}

/// Verifies: REQ-TEXT-4. Technique: exhaustive (every code point of class
/// `SA`). Oracle: reference (the tree's database, by its table): ICU4X's
/// line machine sends a code point of class `SA` to the dictionary of its
/// script -- Thai, Lao, Khmer or Myanmar -- and one of any other script to
/// none, so that the runs `line_breaks` gives the dictionary, of class
/// `SA` and of one script each, are runs the dictionary takes whole.
#[test]
fn icu4x_s_line_machine_sends_a_code_point_of_class_sa_to_the_dictionary_of_its_script() {
    let line = &machines()[0];
    let (classes, class_names) = column("lb");
    let (scripts, script_names) = column("sc");
    let mut counted = 0;
    let mut wrong = Vec::new();
    for (at, (_, given)) in line.behaviours.iter().enumerate() {
        if class_names[usize::from(classes[at])] != "SA" {
            continue;
        }
        counted += 1;
        let expected = match script_names[usize::from(scripts[at])].as_str() {
            "Thai" => "Thai",
            "Laoo" => "Lao",
            "Khmr" => "Khmer",
            "Mymr" => "Myanmar",
            _ => "None",
        };
        if given != expected {
            wrong.push(format!("U+{at:04X}: {given}, of {expected}"));
        }
    }
    println!("{counted} code points of class SA");
    assert!(counted > 0, "code points of class SA");
    assert_eq!(wrong, Vec::<String>::new());
}
