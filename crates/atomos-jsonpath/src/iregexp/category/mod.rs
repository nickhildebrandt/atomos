// SPDX-License-Identifier: Apache-2.0

//! Unicode's General Category of a character (The Unicode Standard,
//! section 4.5), from the Unicode Character Database 18.0.0 ([`table`]),
//! and the categories an I-Regexp's `\p{..}` names (RFC 9485, section 3).

mod table;

/// A General Category value, by the abbreviation the Unicode Character
/// Database writes it with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Category {
    /// A control character.
    Cc,
    /// A format character.
    Cf,
    /// An unassigned code point, noncharacters among them.
    Cn,
    /// A private-use character.
    Co,
    /// A surrogate code point.
    Cs,
    /// A lowercase letter.
    Ll,
    /// A modifier letter.
    Lm,
    /// Another letter.
    Lo,
    /// A titlecase letter.
    Lt,
    /// An uppercase letter.
    Lu,
    /// A spacing mark.
    Mc,
    /// An enclosing mark.
    Me,
    /// A nonspacing mark.
    Mn,
    /// A decimal digit.
    Nd,
    /// A letter number.
    Nl,
    /// Another number.
    No,
    /// A connector punctuation.
    Pc,
    /// A dash punctuation.
    Pd,
    /// A closing punctuation.
    Pe,
    /// A final quotation mark.
    Pf,
    /// An initial quotation mark.
    Pi,
    /// Another punctuation.
    Po,
    /// An opening punctuation.
    Ps,
    /// A currency symbol.
    Sc,
    /// A modifier symbol.
    Sk,
    /// A mathematical symbol.
    Sm,
    /// Another symbol.
    So,
    /// The line separator.
    Zl,
    /// The paragraph separator.
    Zp,
    /// A space separator.
    Zs,
}

impl Category {
    /// The abbreviation it is written with.
    pub(crate) fn word(self) -> &'static str {
        match self {
            Self::Cc => "Cc",
            Self::Cf => "Cf",
            Self::Cn => "Cn",
            Self::Co => "Co",
            Self::Cs => "Cs",
            Self::Ll => "Ll",
            Self::Lm => "Lm",
            Self::Lo => "Lo",
            Self::Lt => "Lt",
            Self::Lu => "Lu",
            Self::Mc => "Mc",
            Self::Me => "Me",
            Self::Mn => "Mn",
            Self::Nd => "Nd",
            Self::Nl => "Nl",
            Self::No => "No",
            Self::Pc => "Pc",
            Self::Pd => "Pd",
            Self::Pe => "Pe",
            Self::Pf => "Pf",
            Self::Pi => "Pi",
            Self::Po => "Po",
            Self::Ps => "Ps",
            Self::Sc => "Sc",
            Self::Sk => "Sk",
            Self::Sm => "Sm",
            Self::So => "So",
            Self::Zl => "Zl",
            Self::Zp => "Zp",
            Self::Zs => "Zs",
        }
    }
}

/// The General Category of `character`.
pub(crate) fn category(character: char) -> Category {
    let code = u32::from(character);
    // The runs that begin at or before the code point; the first begins at
    // U+0000, so there is one at least.
    let runs = table::STARTS.partition_point(|start| *start <= code);
    table::CATEGORIES
        .get(runs.saturating_sub(1))
        .copied()
        .unwrap_or(Category::Cn)
}

/// The properties an I-Regexp's `\p{..}` and `\P{..}` may name (RFC 9485,
/// section 3, `IsCategory`): each major class, and each category in it --
/// but the surrogates, `Cs`, which the grammar leaves out.
const PROPERTIES: [&str; 36] = [
    "L", "Ll", "Lm", "Lo", "Lt", "Lu", "M", "Mc", "Me", "Mn", "N", "Nd", "Nl", "No", "P", "Pc",
    "Pd", "Pe", "Pf", "Pi", "Po", "Ps", "Z", "Zl", "Zp", "Zs", "S", "Sc", "Sk", "Sm", "So", "C",
    "Cc", "Cf", "Cn", "Co",
];

/// The property `\p{..}` names with the letters `major` and `minor`,
/// where the grammar has one.
pub(crate) fn property(major: char, minor: Option<char>) -> Option<&'static str> {
    PROPERTIES.into_iter().find(|name| {
        let mut letters = name.chars();
        letters.next() == Some(major) && letters.next() == minor
    })
}

/// Whether `character` has the property `name`: its category, or a
/// category of the major class a single letter names.
pub(crate) fn holds(name: &str, character: char) -> bool {
    let word = category(character).word();
    word == name || (name.len() == 1 && word.starts_with(name))
}

#[cfg(test)]
mod tests {
    use super::{Category, category, holds, property, table};

    /// Specification example: the table begins at U+0000 with a run of its
    /// own, its runs in ascending order, a category each. (Its Unicode
    /// version is held where it is built: atomos-matching's, or it does not
    /// compile.)
    #[test]
    fn the_table_begins_at_the_first_code_point_in_ascending_runs() {
        assert_eq!(table::STARTS.first(), Some(&0));
        assert_eq!(table::STARTS.len(), table::CATEGORIES.len());
        assert!(table::STARTS.windows(2).all(|pair| pair[0] < pair[1]));
    }

    /// Specification example, the Unicode Character Database 18.0.0's
    /// `DerivedGeneralCategory.txt`: the table names each of the thirty
    /// General Categories, each by its abbreviation there, and gives each
    /// as many code points as the file's "Total code points" says.
    #[test]
    fn the_table_gives_each_category_its_code_points_in_the_database() {
        let totals = [
            ("Cc", 65),
            ("Cf", 170),
            ("Cn", 801_723),
            ("Co", 137_468),
            ("Cs", 2048),
            ("Ll", 2366),
            ("Lm", 473),
            ("Lo", 153_396),
            ("Lt", 31),
            ("Lu", 1906),
            ("Mc", 477),
            ("Me", 13),
            ("Mn", 2090),
            ("Nd", 770),
            ("Nl", 562),
            ("No", 915),
            ("Pc", 10),
            ("Pd", 27),
            ("Pe", 78),
            ("Pf", 10),
            ("Pi", 12),
            ("Po", 643),
            ("Ps", 80),
            ("Sc", 67),
            ("Sk", 127),
            ("Sm", 1005),
            ("So", 7561),
            ("Zl", 1),
            ("Zp", 1),
            ("Zs", 17),
        ];
        let mut counted: Vec<(&str, u32)> = Vec::new();
        let ends = table::STARTS.iter().skip(1).copied().chain([0x11_0000]);
        for ((start, end), category) in table::STARTS.iter().zip(ends).zip(table::CATEGORIES) {
            let word = category.word();
            match counted.iter_mut().find(|(known, _)| *known == word) {
                Some((_, total)) => *total += end - start,
                None => counted.push((word, end - start)),
            }
        }
        counted.sort_unstable();
        assert_eq!(counted, totals);
    }

    /// Specification example, the Unicode Character Database 18.0.0's
    /// `DerivedGeneralCategory.txt`: a character of each kind the table
    /// distinguishes, the first and the last code point among them.
    #[test]
    fn a_character_has_the_category_the_unicode_character_database_gives_it() {
        let cases = [
            ('\0', Category::Cc),
            ('A', Category::Lu),
            ('a', Category::Ll),
            ('\u{1C5}', Category::Lt),
            ('\u{2B0}', Category::Lm),
            ('\u{5D0}', Category::Lo),
            ('\u{300}', Category::Mn),
            ('\u{903}', Category::Mc),
            ('\u{20DD}', Category::Me),
            ('7', Category::Nd),
            ('\u{2160}', Category::Nl),
            ('\u{B2}', Category::No),
            ('_', Category::Pc),
            ('-', Category::Pd),
            ('(', Category::Ps),
            (')', Category::Pe),
            ('\u{AB}', Category::Pi),
            ('\u{BB}', Category::Pf),
            ('!', Category::Po),
            ('+', Category::Sm),
            ('$', Category::Sc),
            ('^', Category::Sk),
            ('\u{A9}', Category::So),
            (' ', Category::Zs),
            ('\u{2028}', Category::Zl),
            ('\u{2029}', Category::Zp),
            ('\u{AD}', Category::Cf),
            ('\u{E000}', Category::Co),
            ('\u{378}', Category::Cn),
            ('\u{10FFFF}', Category::Cn),
        ];
        for (character, expected) in cases {
            assert_eq!(
                category(character),
                expected,
                "U+{:04X}",
                u32::from(character)
            );
        }
    }

    /// Equivalence partition of a property's names (RFC 9485, section 3,
    /// `IsCategory`): a major class alone, a category in it, a second
    /// letter the major class has not, and the surrogates the grammar
    /// leaves out.
    #[test]
    fn a_property_is_named_by_the_letters_the_grammar_gives_it() {
        assert_eq!(property('L', None), Some("L"));
        assert_eq!(property('L', Some('u')), Some("Lu"));
        assert_eq!(property('L', Some('c')), None);
        assert_eq!(property('C', Some('s')), None);
        assert!(holds("L", '\u{5D0}'));
        assert!(holds("Lo", '\u{5D0}'));
        assert!(!holds("Lu", '\u{5D0}'));
        assert!(!holds("N", 'a'));
    }
}
