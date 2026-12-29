// SPDX-License-Identifier: Apache-2.0

//! Where a text's grapheme clusters begin: the extended grapheme clusters
//! of Unicode Standard Annex #29, of the version of the crate's other table
//! ([`crate::UNICODE_VERSION`]), each a character a reader takes as one --
//! a letter and its marks, a Hangul syllable of jamo, a conjunct of an
//! Indic script, an emoji of several joined, a flag of two regional
//! indicators, a carriage return and the line feed after it.
//!
//! A [`Segmenter`] is handed a text one character at a time and says of
//! each whether a cluster begins at it, by rules GB3 to GB999, in state of
//! a fixed size: the character before, and what the rules that look
//! further back ask -- how far the text is into an emoji a joiner joins to
//! the next (GB11), whether it ends in a virama and the extenders after it
//! before a consonant (`GB9c`), and whether the regional indicators that
//! end it are odd in number (GB12, GB13). So a terminal can join each
//! character it is handed to the cluster before it, as it is handed.
//! [`clusters`] splits a whole text.
//!
//! What the rules ask of each character -- its `Grapheme_Cluster_Break`,
//! its `Indic_Conjunct_Break` and whether it is `Extended_Pictographic` --
//! comes from tables generated from the Unicode Character Database's files
//! in this crate's `data/character-database/` ([`table`]), and the
//! boundaries are held to every case of Unicode's own test data,
//! `GraphemeBreakTest.txt`, beside them.

mod table;

use std::iter::FusedIterator;
use std::str::CharIndices;

/// A character's `Grapheme_Cluster_Break`, as the database names each
/// value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cluster {
    /// Every character no other value names.
    Other,
    /// CARRIAGE RETURN.
    Cr,
    /// LINE FEED.
    Lf,
    /// A control, a separator of lines or paragraphs, or a format character
    /// that is no joiner.
    Control,
    /// A mark, or another character that extends the one before.
    Extend,
    /// ZERO WIDTH JOINER.
    Zwj,
    /// A regional indicator, of which two are a flag.
    RegionalIndicator,
    /// A character that joins the one after it.
    Prepend,
    /// A spacing mark.
    SpacingMark,
    /// A Hangul leading consonant.
    L,
    /// A Hangul vowel, or a character that conjoins as one.
    V,
    /// A Hangul trailing consonant.
    T,
    /// A Hangul syllable of a leading consonant and a vowel.
    Lv,
    /// A Hangul syllable of a leading consonant, a vowel and a trailing
    /// consonant.
    Lvt,
}

/// A character's `Indic_Conjunct_Break`, which rule `GB9c` reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Conjunct {
    /// Every character no other value names.
    None,
    /// A virama, which links the consonants either side of it.
    Linker,
    /// A consonant a virama links.
    Consonant,
    /// A character that may stand between a virama and the consonant it
    /// links.
    Extend,
}

/// The table is of the crate's one version of Unicode, the width table's:
/// a build of tables of two versions fails.
const _: () = assert!(
    same(table::VERSION, crate::UNICODE_VERSION),
    "the tables of grapheme clusters and of widths are of two versions of Unicode"
);

/// Whether `one` and `other` are the same text, as a constant can ask it.
const fn same(one: &str, other: &str) -> bool {
    let (mut one, mut other) = (one.as_bytes(), other.as_bytes());
    loop {
        match (one.split_first(), other.split_first()) {
            (None, None) => return true,
            (Some((first, rest)), Some((second, others))) if *first == *second => {
                one = rest;
                other = others;
            }
            _ => return false,
        }
    }
}

/// What the rules ask of a character.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Properties {
    /// Its `Grapheme_Cluster_Break`.
    cluster: Cluster,
    /// Its `Indic_Conjunct_Break`.
    conjunct: Conjunct,
    /// Whether it is `Extended_Pictographic`.
    pictographic: bool,
}

/// What the rules ask of a character the tables name not: `Other`, `None`
/// and no pictograph.
const OTHER: Properties = Properties {
    cluster: Cluster::Other,
    conjunct: Conjunct::None,
    pictographic: false,
};

/// What the rules ask of `character`: the printable ASCII characters at
/// once, every other from the tables.
fn properties(character: char) -> Properties {
    if matches!(character, ' '..='~') {
        OTHER
    } else {
        looked_up(character)
    }
}

/// What the tables say of `character`.
fn looked_up(character: char) -> Properties {
    let pictographs = &table::PICTOGRAPHS;
    let at = pictographs.partition_point(|&(_, last)| last < character);
    Properties {
        cluster: ranged(&table::CLUSTERS, character).unwrap_or(Cluster::Other),
        conjunct: ranged(&table::CONJUNCTS, character).unwrap_or(Conjunct::None),
        pictographic: pictographs
            .get(at)
            .is_some_and(|&(first, _)| first <= character),
    }
}

/// The value of the range of `ranges`, in order and apart, that holds
/// `character`.
fn ranged<T: Copy>(ranges: &[(char, char, T)], character: char) -> Option<T> {
    let at = ranges.partition_point(|&(_, last, _)| last < character);
    ranges
        .get(at)
        .filter(|&&(first, ..)| first <= character)
        .map(|&(.., value)| value)
}

/// How far the text so far is into an emoji that a joiner joins to the
/// next (GB11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Emoji {
    /// It ends in no pictograph.
    #[default]
    None,
    /// It ends in a pictograph and the extenders after it,
    /// `Extended_Pictographic Extend*`.
    Pictograph,
    /// It ends in a pictograph, its extenders and a joiner,
    /// `Extended_Pictographic Extend* ZWJ`: what GB11 joins a pictograph
    /// to.
    Joined,
}

/// Where the grapheme clusters of a text handed one character at a time
/// begin: [`Segmenter::boundary_before`] says it of each character, by the
/// rules of Unicode Standard Annex #29 for extended grapheme clusters.
///
/// Its state is of a fixed size, and a copy of it goes on where the
/// original would: a terminal keeps one beside the cell it last wrote, and
/// a new one -- [`Segmenter::new`] -- where a cluster can join nothing
/// before it, as after the cursor moved. A new one is right after any
/// boundary too: what the rules read before a boundary never reaches past
/// it.
///
/// ```
/// use atomos_terminal_text::Segmenter;
///
/// let mut segmenter = Segmenter::new();
/// // A man, a joiner and a woman: one emoji, then a letter.
/// let begins: Vec<bool> = "\u{1f468}\u{200d}\u{1f469}a"
///     .chars()
///     .map(|character| segmenter.boundary_before(character))
///     .collect();
/// assert_eq!(begins, [true, false, false, true]);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Segmenter {
    /// What the rules ask of the character before, none at the start of
    /// the text.
    previous: Option<Properties>,
    /// How far the text so far is into an emoji a joiner joins (GB11).
    emoji: Emoji,
    /// Whether the text so far ends in a virama and the characters that may
    /// follow it, `InCB=Linker InCB=Extend*`: what `GB9c` joins a consonant
    /// to.
    linked: bool,
    /// Whether the regional indicators that end the text so far are odd in
    /// number: the last of them waits for the second of its flag (GB12,
    /// GB13).
    odd_indicators: bool,
}

impl Segmenter {
    /// A segmenter at the start of a text.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            previous: None,
            emoji: Emoji::None,
            linked: false,
            odd_indicators: false,
        }
    }

    /// Whether a grapheme cluster begins at `next`, the character after
    /// every one handed before: at the first of a text always (GB1), and
    /// after it unless a rule of Unicode Standard Annex #29 joins `next` to
    /// the character before.
    pub fn boundary_before(&mut self, next: char) -> bool {
        let next = properties(next);
        let boundary = self
            .previous
            .is_none_or(|previous| self.breaks(previous, next));
        self.advance(next);
        boundary
    }

    /// Whether the rules break between `previous`, the last character
    /// handed, and `next`: the first rule that names the two decides.
    fn breaks(self, previous: Properties, next: Properties) -> bool {
        use Cluster::{
            Control, Cr, Extend, L, Lf, Lv, Lvt, Prepend, RegionalIndicator, SpacingMark, T, V, Zwj,
        };
        match (previous.cluster, next.cluster) {
            // GB3: a carriage return and its line feed are one; GB6, GB7,
            // GB8: the jamo of a Hangul syllable.
            (Cr, Lf) | (L, L | V | Lv | Lvt) | (Lv | V, V | T) | (Lvt | T, T) => false,
            // GB4, GB5: a control stands alone.
            (Control | Cr | Lf, _) | (_, Control | Cr | Lf) => true,
            // GB9, GB9a: an extender, a joiner and a spacing mark join the
            // character before; GB9b: a prepended character the one after.
            (_, Extend | Zwj | SpacingMark) | (Prepend, _) => false,
            // GB9c: a consonant a virama links.
            _ if self.linked && next.conjunct == Conjunct::Consonant => false,
            // GB11: a pictograph a joiner joins to one before.
            _ if self.emoji == Emoji::Joined && next.pictographic => false,
            // GB12, GB13: the second regional indicator of a flag.
            (RegionalIndicator, RegionalIndicator) => !self.odd_indicators,
            // GB999.
            _ => true,
        }
    }

    /// The state after `next`, handed after the text so far.
    fn advance(&mut self, next: Properties) {
        self.emoji = if next.pictographic {
            Emoji::Pictograph
        } else {
            match (self.emoji, next.cluster) {
                (Emoji::Pictograph, Cluster::Extend) => Emoji::Pictograph,
                (Emoji::Pictograph, Cluster::Zwj) => Emoji::Joined,
                _ => Emoji::None,
            }
        };
        self.linked = match next.conjunct {
            Conjunct::Linker => true,
            Conjunct::Extend => self.linked,
            Conjunct::None | Conjunct::Consonant => false,
        };
        self.odd_indicators = next.cluster == Cluster::RegionalIndicator && !self.odd_indicators;
        self.previous = Some(next);
    }
}

/// The grapheme clusters of `text`, in order, each a piece of it: together
/// they are the text, and none is empty.
///
/// ```
/// use atomos_terminal_text::clusters;
///
/// // Two flags and an e with an acute accent.
/// let text = "\u{1f1e9}\u{1f1ea}\u{1f1eb}\u{1f1f7}e\u{301}";
/// let pieces: Vec<&str> = clusters(text).collect();
/// assert_eq!(pieces, ["\u{1f1e9}\u{1f1ea}", "\u{1f1eb}\u{1f1f7}", "e\u{301}"]);
/// ```
#[must_use]
pub fn clusters(text: &str) -> Clusters<'_> {
    Clusters {
        text,
        characters: text.char_indices(),
        segmenter: Segmenter::new(),
        start: 0,
    }
}

/// The grapheme clusters of a text ([`clusters`]).
#[derive(Debug, Clone)]
pub struct Clusters<'a> {
    /// The text.
    text: &'a str,
    /// Its characters not yet handed to the segmenter.
    characters: CharIndices<'a>,
    /// The segmenter, handed every character before them.
    segmenter: Segmenter,
    /// Where the cluster not yet given begins.
    start: usize,
}

impl<'a> Iterator for Clusters<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<&'a str> {
        for (at, character) in self.characters.by_ref() {
            // The first character begins the first cluster, which it does
            // not end.
            if self.segmenter.boundary_before(character) && at > self.start {
                let cluster = self.text.get(self.start..at);
                self.start = at;
                return cluster;
            }
        }
        let last = self.text.get(self.start..).filter(|last| !last.is_empty());
        self.start = self.text.len();
        last
    }
}

impl FusedIterator for Clusters<'_> {}

#[cfg(test)]
mod tests {
    use super::{
        Cluster, Conjunct, OTHER, Segmenter, clusters, looked_up, properties, same, table,
    };

    /// The clusters of `text`.
    fn split(text: &str) -> Vec<&str> {
        clusters(text).collect()
    }

    /// Each rule's cases: a text, its clusters, and the rule that joins or
    /// parts them.
    const RULES: &[(&str, &[&str], &str)] = &[
        ("", &[], "GB1, GB2: an empty text has no cluster"),
        ("a", &["a"], "GB1, GB2"),
        ("\r\n", &["\r\n"], "GB3"),
        (
            "\n\r",
            &["\n", "\r"],
            "GB4, GB5: not a line feed and its return",
        ),
        (
            "\r\u{308}",
            &["\r", "\u{308}"],
            "GB4: nothing joins a control",
        ),
        ("\u{7}\u{308}", &["\u{7}", "\u{308}"], "GB4"),
        ("a\r", &["a", "\r"], "GB5"),
        ("a\u{0}", &["a", "\u{0}"], "GB5"),
        ("\u{1100}\u{1161}", &["\u{1100}\u{1161}"], "GB6: L V"),
        ("\u{1100}\u{1100}", &["\u{1100}\u{1100}"], "GB6: L L"),
        ("\u{1100}\u{ac00}", &["\u{1100}\u{ac00}"], "GB6: L LV"),
        ("\u{1100}\u{ac01}", &["\u{1100}\u{ac01}"], "GB6: L LVT"),
        (
            "\u{1100}\u{11a8}",
            &["\u{1100}", "\u{11a8}"],
            "GB6 names no T",
        ),
        ("\u{ac00}\u{1161}", &["\u{ac00}\u{1161}"], "GB7: LV V"),
        ("\u{1161}\u{11a8}", &["\u{1161}\u{11a8}"], "GB7: V T"),
        (
            "\u{ac00}\u{1100}",
            &["\u{ac00}", "\u{1100}"],
            "GB7 names no L",
        ),
        ("\u{ac01}\u{11a8}", &["\u{ac01}\u{11a8}"], "GB8: LVT T"),
        ("\u{11a8}\u{11a8}", &["\u{11a8}\u{11a8}"], "GB8: T T"),
        (
            "\u{ac01}\u{1161}",
            &["\u{ac01}", "\u{1161}"],
            "GB8 names no V",
        ),
        ("a\u{308}\u{301}", &["a\u{308}\u{301}"], "GB9: extenders"),
        ("a\u{200d}", &["a\u{200d}"], "GB9: a joiner"),
        (
            "\u{915}\u{903}",
            &["\u{915}\u{903}"],
            "GB9a: a spacing mark",
        ),
        ("\u{600}1", &["\u{600}1"], "GB9b: a prepended mark"),
        ("\u{600}\r", &["\u{600}", "\r"], "GB5 before GB9b"),
        (
            "\u{915}\u{94d}\u{924}",
            &["\u{915}\u{94d}\u{924}"],
            "GB9c: KA, virama, TA",
        ),
        (
            "\u{915}\u{94d}\u{200d}\u{924}",
            &["\u{915}\u{94d}\u{200d}\u{924}"],
            "GB9c: a joiner between the virama and the consonant",
        ),
        (
            "\u{915}\u{94d}\u{94d}\u{924}",
            &["\u{915}\u{94d}\u{94d}\u{924}"],
            "GB9c: two viramas",
        ),
        (
            "\u{11a3a}\u{11a0b}",
            &["\u{11a3a}\u{11a0b}"],
            "GB9c: a linker that is no extender, as Unicode 18.0.0 has it",
        ),
        ("\u{915}\u{924}", &["\u{915}", "\u{924}"], "GB9c: no virama"),
        (
            "\u{915}\u{94d}a\u{924}",
            &["\u{915}\u{94d}", "a", "\u{924}"],
            "GB9c: a letter between",
        ),
        (
            "\u{1f468}\u{200d}\u{1f469}",
            &["\u{1f468}\u{200d}\u{1f469}"],
            "GB11: man, joiner, woman",
        ),
        (
            "\u{1f476}\u{1f3ff}\u{200d}\u{1f476}",
            &["\u{1f476}\u{1f3ff}\u{200d}\u{1f476}"],
            "GB11: a skin tone between",
        ),
        (
            "a\u{200d}\u{1f476}",
            &["a\u{200d}", "\u{1f476}"],
            "GB11: no pictograph before the joiner",
        ),
        (
            "\u{1f476}\u{200d}\u{200d}\u{1f476}",
            &["\u{1f476}\u{200d}\u{200d}", "\u{1f476}"],
            "GB11: two joiners",
        ),
        (
            "\u{1f1e6}\u{1f1e7}\u{1f1e8}",
            &["\u{1f1e6}\u{1f1e7}", "\u{1f1e8}"],
            "GB12: a flag, then an indicator alone",
        ),
        (
            "a\u{1f1e6}\u{1f1e7}\u{1f1e8}\u{1f1e9}",
            &["a", "\u{1f1e6}\u{1f1e7}", "\u{1f1e8}\u{1f1e9}"],
            "GB13: two flags after a letter",
        ),
        (
            "\u{1f1e6}\u{308}\u{1f1e7}",
            &["\u{1f1e6}\u{308}", "\u{1f1e7}"],
            "GB13: an extender parts the indicators",
        ),
        ("ab", &["a", "b"], "GB999"),
        ("\u{4e00}\u{4e01}", &["\u{4e00}", "\u{4e01}"], "GB999"),
    ];

    /// Verifies: REQ-OUT-6. Technique: decision-table (each rule of
    /// Unicode Standard Annex #29 for extended grapheme clusters, a case it
    /// joins and one it leaves to the next). Oracle: specification
    /// (UAX #29 revision 49, of Unicode 18.0.0, section 3.1.1).
    #[test]
    fn each_rule_joins_what_it_names_and_nothing_else() {
        for &(text, expected, rule) in RULES {
            assert_eq!(split(text), expected, "{rule}: {text:?}");
        }
    }

    /// Verifies: REQ-OUT-6. Technique: state-transition (the first
    /// character, a character joined, a new segmenter after a boundary, a
    /// copy). Oracle: specification (the segmenter as documented).
    #[test]
    fn a_segmenter_says_each_character_s_boundary_and_its_copy_goes_on_alike() {
        let mut segmenter = Segmenter::new();
        assert_eq!(segmenter, Segmenter::default());
        assert!(segmenter.boundary_before('\u{1f1e6}'), "GB1");
        let mut copy = segmenter;
        assert!(!segmenter.boundary_before('\u{1f1e7}'), "a flag");
        assert!(!copy.boundary_before('\u{1f1e7}'), "the copy alike");
        assert!(segmenter.boundary_before('\u{1f1e8}'), "a third indicator");
        assert!(Segmenter::new().boundary_before('\u{308}'), "GB1 first");
    }

    /// Verifies: REQ-OUT-4, REQ-OUT-6. Technique: exhaustive (every ASCII
    /// character). Oracle: reference (the table itself, which the printable
    /// characters are not looked up in).
    #[test]
    fn the_printable_ascii_characters_are_what_the_table_says() {
        for character in '\u{0}'..='\u{7f}' {
            assert_eq!(properties(character), looked_up(character), "{character:?}");
        }
        assert_eq!(looked_up('a'), OTHER);
        assert_eq!(looked_up('\r').cluster, Cluster::Cr);
        assert_eq!(looked_up('\u{94d}').conjunct, Conjunct::Linker);
        assert!(looked_up('\u{a9}').pictographic, "the copyright sign");
        assert_eq!(looked_up('\u{10ffff}'), OTHER);
    }

    /// Verifies: REQ-OUT-4. Technique: specification-based (each table's
    /// invariant: its ranges in order and apart). Oracle: invariant.
    #[test]
    fn each_table_is_in_order_and_apart() {
        let clusters: Vec<(char, char)> = table::CLUSTERS
            .iter()
            .map(|range| (range.0, range.1))
            .collect();
        let conjuncts: Vec<(char, char)> = table::CONJUNCTS
            .iter()
            .map(|range| (range.0, range.1))
            .collect();
        for ranges in [&clusters[..], &conjuncts[..], &table::PICTOGRAPHS[..]] {
            for range in ranges {
                assert!(range.0 <= range.1, "{range:?}");
            }
            for pair in ranges.windows(2) {
                assert!(pair[0].1 < pair[1].0, "{pair:?}");
            }
        }
    }

    /// Verifies: REQ-OUT-4. Technique: partition (one text, the same, a
    /// longer, another of its length). Oracle: specification.
    #[test]
    fn two_texts_are_the_same_only_byte_for_byte() {
        assert!(same("18.0.0", "18.0.0"));
        assert!(same("", ""));
        assert!(!same("18.0.0", "18.0"));
        assert!(!same("18.0", "18.0.0"));
        assert!(!same("18.0.0", "17.0.0"));
    }
}
