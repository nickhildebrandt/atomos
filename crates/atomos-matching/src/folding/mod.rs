// SPDX-License-Identifier: Apache-2.0

//! The one folding: a text made into the form two texts are compared in,
//! case, accents and compatibility forms aside.
//!
//! It is Unicode's compatibility caseless match (The Unicode Standard,
//! chapter 3, definition D146) -- `NFKD(toCasefold(NFKD(toCasefold(NFD(X)))))`
//! -- with every combining mark that stacks on its base then removed: each
//! character of a canonical combining class other than 0, save the nukta
//! (7) and the virama (9). So an accent never decides a match:
//! `"Stra\u{DF}e"`, `"STRASSE"` and `"strasse"` fold alike, `"S\u{E3}o
//! Paulo"` to `"sao paulo"`, the ligature `"\u{FB01}le"` to `"file"`, a
//! full-width `"\u{FF21}"` to `"a"`, and the Greek `"\u{1F80}"` -- alpha
//! with psili and ypogegrammeni -- to `"\u{3B1}\u{3B9}"`, its iota written
//! out as the folding writes it.
//!
//! Every default-ignorable code point -- Unicode's property
//! `Default_Ignorable_Code_Point`, from the same version's
//! `DerivedCoreProperties.txt` ([`table`]) -- is dropped too, as
//! `NFKC_Casefold` drops them: the soft hyphen a translation breaks a long
//! word with, the zero-width space, the word joiner, the byte order mark,
//! the marks and embeddings of bidirectional text, the variation
//! selectors, the tag characters and the Hangul fillers. None is shown as
//! a letter, so none decides a match: `"Bild\u{AD}schirm"` folds to
//! `"bildschirm"`, `"\u{2764}\u{FE0F}"` to `"\u{2764}"`. Save two: the
//! zero-width non-joiner U+200C and joiner U+200D are kept, being written
//! on purpose and seen -- Persian's half space between a word's parts,
//! a conjunct's half form in the scripts of India, one emoji made of
//! several (decision 0205).
//!
//! A mark of class 0 is no accent but a letter's part: the vowel signs of
//! the scripts of India and South-East Asia -- Devanagari's `\u{93F}` and
//! `\u{93E}`, Tamil's, Thai's `\u{E31}` -- which tell `"\u{915}\u{93F}"`
//! from `"\u{915}\u{93E}"` as `"ki"` from `"ka"`. They are kept, as are the
//! nukta, which makes another consonant of one, and the virama, which
//! takes a consonant's vowel away: removed, each would make two words one.
//!
//! The case folding is Unicode's full folding (statuses C and F), from a
//! table of the very Unicode version `unicode-normalization`'s
//! decompositions and combining classes are of ([`table`]), as the
//! default-ignorable code points are, so that one folding is of one
//! version. Every step works on one character at a time, so the folding
//! of a text is the folding of its characters, one after another: what
//! [`Candidate`](crate::Candidate) relies on to know which character of a
//! text made which of its folding. A character of ASCII folds to its lower
//! case, without a lookup.

mod table;

use std::cmp::Ordering;

use unicode_normalization::char::{
    canonical_combining_class, decompose_canonical, decompose_compatible,
};

use table::{CASE_FOLDING, DEFAULT_IGNORABLE};

// One folding, one Unicode version: the tables are of the version the
// decompositions and combining classes are of.
const _: () = assert!(
    table::VERSION.0 == crate::UNICODE_VERSION.0
        && table::VERSION.1 == crate::UNICODE_VERSION.1
        && table::VERSION.2 == crate::UNICODE_VERSION.2,
    "the folding's tables are of another Unicode version than the decompositions"
);

// A character of ASCII folds without a lookup: none is default-ignorable.
const _: () = assert!(
    !DEFAULT_IGNORABLE[0].0.is_ascii(),
    "a default-ignorable code point is of ASCII"
);

/// The zero-width non-joiner, which the folding keeps.
const ZERO_WIDTH_NON_JOINER: char = '\u{200C}';

/// The zero-width joiner, which the folding keeps.
const ZERO_WIDTH_JOINER: char = '\u{200D}';

/// `text` folded: each of its characters folded on its own (the crate's
/// folding: its default-ignorable code points dropped, case folded,
/// decomposed, its stacking marks removed), one after another.
#[must_use]
pub fn folded(text: &str) -> String {
    let mut folded = String::with_capacity(text.len());
    for character in text.chars() {
        folded_character(character, &mut |made| folded.push(made));
    }
    folded
}

/// The folding of one character, each character it makes handed to
/// `emit` in order: none for a stacking mark or a dropped default-ignorable
/// code point, one or more for any other.
pub(crate) fn folded_character(character: char, emit: &mut impl FnMut(char)) {
    caseless_character(character, &mut |made| {
        if !is_stacking(made) {
            emit(made);
        }
    });
}

/// The folding of one character with the stacking marks it removes
/// kept: each character the compatibility caseless match makes of it
/// handed to `emit` in order, with whether it is a stacking mark -- one
/// [`folded`] drops. The order of names weighs those marks at its second
/// level (`collation`).
pub(crate) fn marked_character(character: char, emit: &mut impl FnMut(char, bool)) {
    caseless_character(character, &mut |made| emit(made, is_stacking(made)));
}

/// Unicode's compatibility caseless match of one character
/// (`NFKD(toCasefold(NFKD(toCasefold(NFD(X)))))`), its dropped
/// default-ignorable code point made nothing: each character it makes
/// handed to `emit` in order, stacking marks among them.
fn caseless_character(character: char, emit: &mut impl FnMut(char)) {
    if character.is_ascii() {
        emit(character.to_ascii_lowercase());
        return;
    }
    if is_dropped(character) {
        return;
    }
    decompose_canonical(character, |canonical| {
        case_folded(canonical, &mut |once| {
            decompose_compatible(once, |compatible| {
                case_folded(compatible, &mut |twice| {
                    decompose_compatible(twice, &mut *emit);
                });
            });
        });
    });
}

/// Whether `character` is a default-ignorable code point the folding
/// drops: every one save the zero-width non-joiner and joiner.
fn is_dropped(character: char) -> bool {
    !matches!(character, ZERO_WIDTH_NON_JOINER | ZERO_WIDTH_JOINER)
        && is_default_ignorable(character)
}

/// Whether `character` has Unicode's property
/// `Default_Ignorable_Code_Point`: a code point a renderer draws as
/// nothing where it has no glyph of its own to show (The Unicode Standard,
/// section 5.21) -- the one table of it in the workspace.
#[must_use]
pub fn is_default_ignorable(character: char) -> bool {
    DEFAULT_IGNORABLE
        .binary_search_by(|&(first, last)| {
            if last < character {
                Ordering::Less
            } else if first > character {
                Ordering::Greater
            } else {
                Ordering::Equal
            }
        })
        .is_ok()
}

/// Whether `character` is a mark that stacks on its base, which the
/// folding removes: of a canonical combining class other than 0, and
/// neither a nukta (7) nor a virama (9).
fn is_stacking(character: char) -> bool {
    !matches!(canonical_combining_class(character), 0 | NUKTA | VIRAMA)
}

/// The canonical combining class of the nukta.
const NUKTA: u8 = 7;

/// The canonical combining class of the virama.
const VIRAMA: u8 = 9;

/// The full case folding of one character, each character it makes
/// handed to `emit`: the table's, or the character itself where the table
/// has none.
fn case_folded(character: char, emit: &mut impl FnMut(char)) {
    if character.is_ascii() {
        emit(character.to_ascii_lowercase());
        return;
    }
    match CASE_FOLDING.binary_search_by_key(&character, |&(from, _)| from) {
        Ok(found) => CASE_FOLDING[found].1.chars().for_each(emit),
        Err(_) => emit(character),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, prop_assume, proptest};
    use proptest::sample::{Index, select};

    use super::table::{CASE_FOLDING, DEFAULT_IGNORABLE, VERSION};
    use super::{case_folded, folded, is_default_ignorable, is_dropped};

    #[test]
    fn a_default_ignorable_code_point_is_dropped() {
        // The soft hyphen a translation breaks a long word with.
        assert_eq!(folded("Bild\u{AD}schirm"), "bildschirm");
        // The zero-width space, the word joiner, the byte order mark.
        assert_eq!(folded("a\u{200B}b\u{2060}c\u{FEFF}"), "abc");
        // A variation selector: an emoji's, an ideograph's, Mongolian's.
        assert_eq!(folded("\u{2764}\u{FE0F}"), "\u{2764}");
        assert_eq!(folded("\u{845B}\u{E0100}"), "\u{845B}");
        assert_eq!(folded("\u{1820}\u{180B}"), "\u{1820}");
        // The tag characters of a subdivision's flag, England's.
        assert_eq!(
            folded("\u{1F3F4}\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}"),
            "\u{1F3F4}"
        );
        // The marks and embeddings of bidirectional text.
        assert_eq!(folded("\u{202B}Ab\u{202C}\u{200F}\u{61C}"), "ab");
        // The Hangul fillers, the half-width one dropped before it is
        // made the full-width one by its compatibility form.
        assert_eq!(folded("\u{3164}\u{FFA0}\u{115F}\u{1160}"), "");
        // The combining grapheme joiner, a mark of class 0.
        assert_eq!(folded("e\u{34F}\u{301}"), "e");
        // Code points the property holds before they are assigned.
        assert_eq!(folded("\u{2065}\u{E0FFF}\u{FFF0}"), "");
    }

    #[test]
    fn the_zero_width_joiner_and_non_joiner_are_kept_and_tell_words_apart() {
        // Persian "mikhaham", I want: the non-joiner is the half space
        // between its prefix and its stem, typed on a key of its own.
        let persian = "\u{645}\u{6CC}\u{200C}\u{62E}\u{648}\u{627}\u{647}\u{645}";
        assert_eq!(folded(persian), persian);
        // Devanagari's half form of ka before ssa, which the joiner asks
        // for in place of the conjunct; it follows the virama, kept too.
        let half = "\u{915}\u{94D}\u{200D}\u{937}";
        assert_eq!(folded(half), half);
        assert_ne!(folded(half), folded("\u{915}\u{94D}\u{937}"));
        // A technologist, one emoji of a woman and a laptop joined.
        assert_eq!(
            folded("\u{1F469}\u{200D}\u{1F4BB}"),
            "\u{1F469}\u{200D}\u{1F4BB}"
        );
    }

    #[test]
    fn only_the_property_is_dropped_not_every_format_character() {
        // Format characters (Cf) the property leaves out, as shown ones:
        // an interlinear annotation's anchor, Arabic's number sign (a
        // prepended concatenation mark), an Egyptian hieroglyph's joiner.
        for shown in ['\u{FFF9}', '\u{600}', '\u{13430}'] {
            assert!(!is_default_ignorable(shown), "{shown:?}");
            assert_eq!(folded(&shown.to_string()), shown.to_string());
        }
        assert!(is_default_ignorable('\u{200C}') && is_default_ignorable('\u{200D}'));
        assert!(!is_dropped('\u{200C}') && !is_dropped('\u{200D}'));
    }

    #[test]
    fn every_dropped_code_point_folds_to_nothing_and_no_other_to_one() {
        let mut dropped = 0_u32;
        for character in (0..=u32::from(char::MAX)).filter_map(char::from_u32) {
            let made = folded(&character.to_string());
            if is_dropped(character) {
                assert_eq!(made, "", "{character:?}");
                dropped += 1;
            } else {
                assert!(!made.chars().any(is_dropped), "{character:?}: {made:?}");
            }
        }
        // Unicode 18.0's property: 4,174 code points, the two joiners kept.
        assert_eq!(dropped, 4_172);
    }

    #[test]
    fn the_default_ignorable_runs_are_ordered_apart_and_hold_their_ends() {
        for pair in DEFAULT_IGNORABLE.windows(2) {
            assert!(u32::from(pair[0].1) + 1 < u32::from(pair[1].0), "{pair:?}");
        }
        for &(first, last) in DEFAULT_IGNORABLE {
            assert!(first <= last);
            assert!(is_default_ignorable(first) && is_default_ignorable(last));
            let before = char::from_u32(u32::from(first) - 1).expect("a character");
            let after = char::from_u32(u32::from(last) + 1).expect("a character");
            assert!(!is_default_ignorable(before), "{before:?}");
            assert!(!is_default_ignorable(after), "{after:?}");
        }
    }

    #[test]
    fn case_accents_and_compatibility_forms_fold_away() {
        assert_eq!(folded("Stra\u{DF}e"), "strasse");
        assert_eq!(folded("STRASSE"), "strasse");
        assert_eq!(folded("\u{1E9E}"), "ss");
        assert_eq!(folded("S\u{E3}o Paulo"), "sao paulo");
        assert_eq!(folded("\u{130}stanbul"), "istanbul");
        assert_eq!(folded("Z\u{FC}RICH"), "zurich");
        assert_eq!(folded("\u{FB01}le"), "file");
        assert_eq!(folded("\u{FF21}\u{FF42}"), "ab");
        assert_eq!(folded("\u{1F80}"), "\u{3B1}\u{3B9}");
        assert_eq!(folded("\u{3A3}\u{3C2}"), "\u{3C3}\u{3C3}");
        assert_eq!(folded("\u{3392}"), "mhz");
        assert_eq!(folded("\u{212B}"), "a");
        assert_eq!(folded(""), "");
        // A Hangul syllable is written out as its letters, which a search
        // typed letter by letter meets.
        assert_eq!(folded("\u{D55C}"), "\u{1112}\u{1161}\u{11AB}");
        // A mark alone folds to nothing.
        assert_eq!(folded("\u{301}"), "");
    }

    #[test]
    fn a_vowel_sign_nukta_or_virama_is_kept_and_tells_words_apart() {
        // Hindi kitab, a book, and katib, a scribe: their vowel signs (Mc,
        // class 0) are all that tell them apart.
        let book = "\u{915}\u{93F}\u{924}\u{93E}\u{92C}";
        let scribe = "\u{915}\u{93E}\u{924}\u{93F}\u{92C}";
        assert_eq!(folded(book), book);
        assert_ne!(folded(book), folded(scribe));
        // Tamil's vowel signs, a spacing mark and one of two parts.
        assert_eq!(folded("\u{B95}\u{BBF}"), "\u{B95}\u{BBF}");
        assert_eq!(folded("\u{B95}\u{BCA}"), "\u{B95}\u{BC6}\u{BBE}");
        // Thai's vowel above (Mn, class 0) and its tone mark (class 107).
        assert_eq!(folded("\u{E01}\u{E31}\u{E48}"), "\u{E01}\u{E31}");
        // A nukta makes za of ja; a virama takes the vowel away.
        assert_ne!(folded("\u{91C}\u{93C}"), folded("\u{91C}"));
        assert_eq!(folded("\u{915}\u{94D}"), "\u{915}\u{94D}");
        // An accent above a Latin letter, and one below, still go.
        assert_eq!(folded("e\u{301}\u{327}"), "e");
    }

    #[test]
    fn the_tables_are_of_the_decompositions_unicode_version() {
        assert_eq!(VERSION, unicode_normalization::UNICODE_VERSION);
        // Unicode 16.0's letters: Latin rams horn and S with a diagonal
        // stroke, and Garay's capitals.
        assert_eq!(folded("\u{A7CB}"), "\u{264}");
        assert_eq!(folded("\u{A7CC}"), "\u{A7CD}");
        assert_eq!(folded("\u{10D50}"), "\u{10D70}");
    }

    #[test]
    fn the_table_is_ordered_and_names_no_character_that_folds_to_itself() {
        for pair in CASE_FOLDING.windows(2) {
            assert!(pair[0].0 < pair[1].0, "{:?}", pair[0].0);
        }
        for &(from, to) in CASE_FOLDING {
            assert_ne!(to, from.to_string());
            assert!(!to.is_empty() && to.chars().count() <= 3);
        }
        let mut made = String::new();
        case_folded('\u{10FFFF}', &mut |character| made.push(character));
        assert_eq!(made, "\u{10FFFF}");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn folding_twice_is_folding_once(text in any::<String>()) {
            let once = folded(&text);
            assert_eq!(folded(&once), once);
        }

        #[test]
        fn ascii_folds_to_its_lower_case(text in "[ -~]{0,64}") {
            assert_eq!(folded(&text), text.to_ascii_lowercase());
        }

        #[test]
        fn a_dropped_code_point_anywhere_in_a_text_changes_nothing(
            text in any::<String>(),
            at in any::<Index>(),
            run in select(DEFAULT_IGNORABLE),
            offset in any::<u32>(),
        ) {
            let (first, last) = run;
            let code = u32::from(first) + offset % (u32::from(last) - u32::from(first) + 1);
            let ignorable = char::from_u32(code).expect("a character");
            prop_assume!(is_dropped(ignorable));
            let places: Vec<usize> = text
                .char_indices()
                .map(|(place, _)| place)
                .chain([text.len()])
                .collect();
            let mut with = text.clone();
            with.insert(places[at.index(places.len())], ignorable);
            assert_eq!(folded(&with), folded(&text));
        }
    }
}
