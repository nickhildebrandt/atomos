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
//! A mark of class 0 is no accent but a letter's part: the vowel signs of
//! the scripts of India and South-East Asia -- Devanagari's `\u{93F}` and
//! `\u{93E}`, Tamil's, Thai's `\u{E31}` -- which tell `"\u{915}\u{93F}"`
//! from `"\u{915}\u{93E}"` as `"ki"` from `"ka"`. They are kept, as are the
//! nukta, which makes another consonant of one, and the virama, which
//! takes a consonant's vowel away: removed, each would make two words one.
//!
//! The case folding is Unicode's full folding (statuses C and F), from a
//! table of the very Unicode version `unicode-normalization`'s
//! decompositions and combining classes are of ([`table`]), so that one
//! folding is of one version. Every step works on one character at a
//! time, so the folding of a text is the folding of its characters, one
//! after another: what [`Candidate`](crate::Candidate) relies on to know
//! which character of a text made which of its folding. A character of
//! ASCII folds to its lower case, without a lookup.

mod table;

use unicode_normalization::char::{
    canonical_combining_class, decompose_canonical, decompose_compatible,
};

use table::CASE_FOLDING;

// One folding, one Unicode version: the case folding's table is of the
// version the decompositions and combining classes are of.
const _: () = assert!(
    table::VERSION.0 == unicode_normalization::UNICODE_VERSION.0
        && table::VERSION.1 == unicode_normalization::UNICODE_VERSION.1
        && table::VERSION.2 == unicode_normalization::UNICODE_VERSION.2,
    "the case folding's table is of another Unicode version than the decompositions"
);

/// `text` folded: each of its characters folded on its own (the crate's
/// folding: case folded, decomposed, its stacking marks removed), one
/// after another.
#[must_use]
pub fn folded(text: &str) -> String {
    let mut folded = String::with_capacity(text.len());
    for character in text.chars() {
        folded_character(character, &mut |made| folded.push(made));
    }
    folded
}

/// The folding of one character, each character it makes handed to
/// `emit` in order: none for a stacking mark, one or more for any other.
pub(crate) fn folded_character(character: char, emit: &mut impl FnMut(char)) {
    if character.is_ascii() {
        emit(character.to_ascii_lowercase());
        return;
    }
    decompose_canonical(character, |canonical| {
        case_folded(canonical, &mut |once| {
            decompose_compatible(once, |compatible| {
                case_folded(compatible, &mut |twice| {
                    decompose_compatible(twice, |made| {
                        if !is_stacking(made) {
                            emit(made);
                        }
                    });
                });
            });
        });
    });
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
    use proptest::prelude::{any, proptest};

    use super::table::{CASE_FOLDING, VERSION};
    use super::{case_folded, folded};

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
    fn the_case_folding_is_of_the_decompositions_unicode_version() {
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
    }
}
