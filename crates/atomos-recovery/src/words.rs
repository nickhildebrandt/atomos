// SPDX-License-Identifier: Apache-2.0

//! The word lists: one of 2,048 words for each language a code is written
//! in, and the one rule a typed word is looked up by.
//!
//! - **English** is BIP-39's list (MIT; `data/words/en.txt`, byte for byte
//!   the file of the BIP whose SHA-256 begins `2f5eed53`).
//! - **German** is dys2p's de-2048, version 1 (Unlicense, CC0 or BSD-3, the
//!   user's choice; `data/words/de.txt`): four to eight letters, no umlaut
//!   and no sharp s.
//!
//! Each list is sorted, of lower-case ASCII letters, and tells its words
//! apart by their first four letters: a word is known once four of its
//! letters are typed, and a word of three letters (English has some) by
//! itself. The compiler holds each list to that as it reads the file in,
//! so a list that breaks it does not build.
//!
//! The lists are not disjoint: 144 words are spelled alike in both, and 499
//! four-letter beginnings are shared. A code is written from its bits,
//! never from its sentence, so a language changes the words and not the
//! secret; the paper names its language, and the reader tells it from the
//! first word that is on one list alone ([`crate::read`]).

/// How many words a list has: one for each eleven bits.
pub(crate) const LENGTH: usize = 2048;

/// How many letters tell a word apart from every other word of its list.
pub(crate) const DISTINCT: usize = 4;

/// A language a code is written in: its word list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Language {
    /// BIP-39's English list.
    English,
    /// dys2p's German list, de-2048.
    German,
}

impl Language {
    /// Every language, in the order a reader that is not told tries them.
    pub const ALL: [Self; 2] = [Self::English, Self::German];

    /// The language's spelling in the header the check binds: its code, as
    /// BCP 47 writes it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::English => "en",
            Self::German => "de",
        }
    }

    /// The language named in both languages a code is written in, its own
    /// name first: what a paper says of its words, so that whoever holds it
    /// knows which list to choose, whichever of the two they read.
    #[must_use]
    pub fn named_in_both(self) -> &'static str {
        match self {
            Self::English => "English (Englisch)",
            Self::German => "Deutsch (German)",
        }
    }

    /// The language's list.
    pub(crate) fn words(self) -> &'static [&'static str; LENGTH] {
        match self {
            Self::English => &ENGLISH,
            Self::German => &GERMAN,
        }
    }

    /// The word of the list at `index`, which is below 2,048.
    pub(crate) fn word_at(self, index: u16) -> &'static str {
        self.words()[usize::from(index) % LENGTH]
    }

    /// What `typed`, a word as typed in lower case, is in this language's
    /// list: anything but lower-case ASCII letters is no word.
    #[must_use]
    pub fn looked_up(self, typed: &str) -> Lookup {
        let words = self.words();
        if !typed.bytes().all(|byte| byte.is_ascii_lowercase()) {
            return Lookup::NoWord;
        }
        if typed.len() < DISTINCT {
            if let Ok(index) = words.binary_search(&typed) {
                return Lookup::Word(index_of(index));
            }
            let first = words.partition_point(|word| *word < typed);
            let begun = words[first..]
                .iter()
                .take_while(|word| word.starts_with(typed))
                .count();
            return if begun == 0 {
                Lookup::NoWord
            } else {
                Lookup::Begun(begun)
            };
        }
        let beginning = &typed[..DISTINCT];
        let first = words.partition_point(|word| *word < beginning);
        match words.get(first) {
            Some(word) if word.starts_with(typed) => Lookup::Word(index_of(first)),
            _ => Lookup::NoWord,
        }
    }

    /// The word `typed` completes to, where it is the beginning of one word
    /// of this list alone: four letters and more, or a word of three in
    /// full -- what an entry field fills in.
    #[must_use]
    pub fn completed(self, typed: &str) -> Option<&'static str> {
        match self.looked_up(typed) {
            Lookup::Word(index) => Some(self.word_at(index)),
            Lookup::Begun(_) | Lookup::NoWord => None,
        }
    }
}

impl std::fmt::Display for Language {
    /// The language's name in English.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::English => "English",
            Self::German => "German",
        })
    }
}

/// What a typed word is in a list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lookup {
    /// The word at this index: it is typed in full, or its first four
    /// letters and more of it.
    Word(u16),
    /// Not yet a word: the beginning of this many, fewer than four letters
    /// typed.
    Begun(usize),
    /// No word of the list, nor the beginning of one.
    NoWord,
}

/// `index`, below 2,048, as a word's index.
fn index_of(index: usize) -> u16 {
    u16::try_from(index % LENGTH).unwrap_or_default()
}

/// BIP-39's English list.
static ENGLISH: [&str; LENGTH] = list(include_str!("../data/words/en.txt"));

/// dys2p's German list, de-2048 version 1.
static GERMAN: [&str; LENGTH] = list(include_str!("../data/words/de.txt"));

/// The words of `text`, one a line, each line ended: refused by the
/// compiler unless there are 2,048, each of three to eight lower-case ASCII
/// letters, in order, and no two begin with the same four letters.
#[expect(
    clippy::large_stack_arrays,
    reason = "evaluated by the compiler alone, into a static: no stack holds it at run time"
)]
const fn list(text: &'static str) -> [&'static str; LENGTH] {
    let mut out = [""; LENGTH];
    let mut rest = text;
    let mut count = 0;
    while !rest.is_empty() {
        let bytes = rest.as_bytes();
        let mut end = 0;
        while bytes[end] != b'\n' {
            assert!(
                bytes[end].is_ascii_lowercase(),
                "a word is lower-case ASCII letters"
            );
            end += 1;
            assert!(end < bytes.len(), "every line is ended");
        }
        assert!(end >= 3 && end <= 8, "a word has three to eight letters");
        assert!(count < LENGTH, "a list has 2,048 words");
        let (word, after) = rest.split_at(end);
        if count > 0 {
            assert!(
                before_by_four(out[count - 1], word),
                "the words are in order, and no two begin with the same four letters"
            );
        }
        out[count] = word;
        count += 1;
        rest = after.split_at(1).1;
    }
    assert!(count == LENGTH, "a list has 2,048 words");
    out
}

/// Whether `earlier` comes before `later` and differs from it within the
/// first four letters, or is a word of three that `later` begins with: in a
/// sorted list, no two words then share their first four letters.
const fn before_by_four(earlier: &str, later: &str) -> bool {
    let (one, other) = (earlier.as_bytes(), later.as_bytes());
    let mut at = 0;
    while at < DISTINCT {
        // A word that ends within the four letters is told apart by its
        // whole -- English's `act` before `action` -- where it is the
        // shorter and so comes first; two words that end together are one.
        if at == one.len() || at == other.len() {
            return one.len() < other.len();
        }
        if one[at] != other[at] {
            return one[at] < other[at];
        }
        at += 1;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::{DISTINCT, ENGLISH, GERMAN, LENGTH, Language, Lookup, before_by_four, list};

    #[test]
    fn the_lists_read_at_run_time_are_the_compiler_s() {
        // The compiler read them once into their statics; read again here,
        // the same words, so the one reader both run is measured.
        assert_eq!(list(include_str!("../data/words/en.txt")), ENGLISH);
        assert_eq!(list(include_str!("../data/words/de.txt")), GERMAN);
    }

    #[test]
    fn the_lists_are_the_files_as_their_sources_publish_them() {
        // The first and last words and a few between, as the BIP and dys2p
        // list them.
        let english = Language::English.words();
        assert_eq!(
            [english[0], english[1], english[1_000], english[LENGTH - 1]],
            ["abandon", "ability", "laptop", "zoo"]
        );
        let german = Language::German.words();
        assert_eq!(
            [german[0], german[1], german[LENGTH - 1]],
            ["abbau", "abbild", "zyklus"]
        );
        // 144 words alike in both, as measured when the lists were chosen.
        let alike = english
            .iter()
            .filter(|word| german.binary_search(word).is_ok())
            .count();
        assert_eq!(alike, 144);
    }

    #[test]
    fn a_word_is_known_by_its_first_four_letters_or_in_full() {
        let english = Language::English;
        let index = |word: &str| {
            u16::try_from(english.words().binary_search(&word).expect("a word")).expect("small")
        };
        assert_eq!(english.looked_up("abandon"), Lookup::Word(0));
        assert_eq!(english.looked_up("aban"), Lookup::Word(0));
        assert_eq!(english.looked_up("aband"), Lookup::Word(0));
        // Letters after the fourth that are not the word's.
        assert_eq!(english.looked_up("abandom"), Lookup::NoWord);
        // A word of three letters, and the four-letter words it begins.
        assert_eq!(english.looked_up("act"), Lookup::Word(index("act")));
        assert_eq!(english.looked_up("acti"), Lookup::Word(index("action")));
        // Fewer than four letters: the beginning of several, or of none.
        assert_eq!(english.looked_up("ab"), Lookup::Begun(10));
        assert_eq!(english.looked_up("xq"), Lookup::NoWord);
        assert_eq!(english.looked_up("zzzz"), Lookup::NoWord);
        assert_eq!(english.looked_up("zzzzzz"), Lookup::NoWord);
        // Anything but lower-case ASCII letters, whatever its length.
        assert_eq!(english.looked_up("Able"), Lookup::NoWord);
        assert_eq!(english.looked_up("a\u{e4}\u{e4}"), Lookup::NoWord);
        assert_eq!(english.looked_up("ab1"), Lookup::NoWord);
        assert_eq!(english.looked_up(""), Lookup::Begun(LENGTH));
        assert_eq!(english.completed("acti"), Some("action"));
        assert_eq!(english.completed("ab"), None);
        assert_eq!(Language::German.completed("zykl"), Some("zyklus"));
    }

    #[test]
    fn every_word_of_each_list_is_found_by_its_four_letters_and_in_full() {
        for language in Language::ALL {
            for (index, word) in language.words().iter().enumerate() {
                let index = u16::try_from(index).expect("small");
                assert_eq!(language.looked_up(word), Lookup::Word(index), "{word}");
                if word.len() >= DISTINCT {
                    assert_eq!(
                        language.looked_up(&word[..DISTINCT]),
                        Lookup::Word(index),
                        "{word}"
                    );
                }
                assert_eq!(language.word_at(index), *word);
            }
        }
    }

    #[test]
    fn a_language_names_itself_and_its_code() {
        assert_eq!(Language::English.word(), "en");
        assert_eq!(Language::German.word(), "de");
        assert_eq!(Language::English.to_string(), "English");
        assert_eq!(Language::German.to_string(), "German");
        assert_eq!(Language::English.named_in_both(), "English (Englisch)");
        assert_eq!(Language::German.named_in_both(), "Deutsch (German)");
    }

    #[test]
    fn two_words_alike_in_their_first_four_letters_are_not_in_order_by_four() {
        assert!(before_by_four("abandon", "ability"));
        assert!(!before_by_four("ability", "abandon"));
        assert!(before_by_four("action", "actor"));
        assert!(!before_by_four("abcdx", "abcdy"));
        assert!(before_by_four("act", "action"));
        assert!(!before_by_four("action", "act"));
        assert!(!before_by_four("act", "act"));
    }
}
