// SPDX-License-Identifier: Apache-2.0

//! Title case, as the GNOME Human Interface Guidelines write a command's
//! label ("Writing Style", header capitalisation) and the desktop's
//! rulebook asks of every one (R23.6): every word begins with a capital
//! letter but an article, a short conjunction or a short preposition inside
//! the label; the first and the last word begin with one whatever they are.
//!
//! The check reads the English original alone -- the identifier a message
//! is looked up by -- since a translation follows its own language's rule
//! (German writes "Speichern unter"). It is a `const fn`, so that a
//! constant that breaks it is a program that does not compile.
//!
//! What a word is, read byte by byte: a run of characters between spaces
//! and slashes. A mnemonic's underscore is not read. A word is judged by its
//! first ASCII letter or digit after any opening punctuation -- a quotation
//! mark, a parenthesis --: a word that begins with a digit, a placeholder
//! (`%s`, `%d`) or a character outside ASCII is a value or a name, and is
//! left as it is written; so is the symbol of a unit of length right after
//! a figure ("15 cm" and "6 in" in a paper's name), whose case is the
//! symbol's own and never a label's.

/// The words that may stay lower case inside a label: the articles, the
/// short conjunctions and the prepositions of three letters or fewer, as
/// the HIG lists them, and "via" and "per", which English treats alike.
pub const MINOR_WORDS: [&str; 20] = [
    "a", "an", "the", "and", "but", "for", "nor", "not", "or", "so", "yet", "as", "at", "by", "in",
    "of", "on", "to", "via", "per",
];

/// The symbols of a unit of length a size is written in, left as their
/// standard writes them where a figure comes before them.
pub const UNIT_SYMBOLS: [&str; 6] = ["mm", "cm", "m", "in", "pt", "px"];

/// Whether `text`, an English label, is written in title case.
#[must_use]
pub const fn is_title_case(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut start = 0;
    let mut first = true;
    let mut after_figure = false;
    while start < bytes.len() {
        if is_separator(bytes[start]) {
            start += 1;
            continue;
        }
        let mut end = start;
        while end < bytes.len() && !is_separator(bytes[end]) {
            end += 1;
        }
        let last = only_separators_from(bytes, end);
        let unit = after_figure && is_unit(bytes, start, end);
        if !unit && !word_is_written_right(bytes, start, end, first, last) {
            return false;
        }
        after_figure = is_figure(bytes, start, end);
        first = false;
        start = end;
    }
    true
}

/// Whether `byte` ends a word: a space or a slash ("Show/Hide").
const fn is_separator(byte: u8) -> bool {
    byte == b' ' || byte == b'/'
}

/// Whether nothing but separators follows `from`.
const fn only_separators_from(bytes: &[u8], from: usize) -> bool {
    let mut index = from;
    while index < bytes.len() {
        if !is_separator(bytes[index]) {
            return false;
        }
        index += 1;
    }
    true
}

/// Whether the word `bytes[start..end]` begins as title case asks: with a
/// capital, or lower case where it is a minor word inside the label, or
/// with no letter at all.
const fn word_is_written_right(
    bytes: &[u8],
    start: usize,
    end: usize,
    first: bool,
    last: bool,
) -> bool {
    // Opening punctuation and a mnemonic's underscore are not read.
    let mut index = start;
    while index < end && (bytes[index] == b'_' || is_opening(bytes[index])) {
        index += 1;
    }
    if index == end {
        return true;
    }
    let lead = bytes[index];
    if lead.is_ascii_uppercase() {
        return true;
    }
    if !lead.is_ascii_lowercase() {
        // A digit, a placeholder or a character outside ASCII: a value.
        return true;
    }
    !first && !last && is_minor(bytes, index, end)
}

/// Whether the word `bytes[start..end]`, opening punctuation left out,
/// begins with a digit: a figure.
const fn is_figure(bytes: &[u8], start: usize, end: usize) -> bool {
    let mut index = start;
    while index < end && is_opening(bytes[index]) {
        index += 1;
    }
    index < end && bytes[index].is_ascii_digit()
}

/// Whether the letters of `bytes[start..end]`, closing punctuation left
/// out, are one of [`UNIT_SYMBOLS`].
const fn is_unit(bytes: &[u8], start: usize, end: usize) -> bool {
    let mut candidate = 0;
    while candidate < UNIT_SYMBOLS.len() {
        if letters_are(bytes, start, end, UNIT_SYMBOLS[candidate].as_bytes()) {
            return true;
        }
        candidate += 1;
    }
    false
}

/// Whether `byte` opens a word without being part of it.
const fn is_opening(byte: u8) -> bool {
    matches!(byte, b'(' | b'[' | b'"' | b'\'')
}

/// Whether the letters of `bytes[start..end]`, closing punctuation and
/// underscores left out, are one of [`MINOR_WORDS`].
const fn is_minor(bytes: &[u8], start: usize, end: usize) -> bool {
    let mut candidate = 0;
    while candidate < MINOR_WORDS.len() {
        if letters_are(bytes, start, end, MINOR_WORDS[candidate].as_bytes()) {
            return true;
        }
        candidate += 1;
    }
    false
}

/// Whether the letters of `bytes[start..end]` -- underscores skipped,
/// closing punctuation after them ignored -- spell `word`.
const fn letters_are(bytes: &[u8], start: usize, end: usize, word: &[u8]) -> bool {
    let mut index = start;
    let mut matched = 0;
    while index < end {
        let byte = bytes[index];
        index += 1;
        if byte == b'_' {
            continue;
        }
        if !byte.is_ascii_alphabetic() {
            // Closing punctuation: the word ends before it, and nothing
            // after it, this byte included, is a letter or a digit.
            return matched == word.len() && only_punctuation(bytes, index - 1, end);
        }
        if matched == word.len() || byte != word[matched] {
            return false;
        }
        matched += 1;
    }
    matched == word.len()
}

/// Whether `bytes[from..end]` holds no letter.
const fn only_punctuation(bytes: &[u8], from: usize, end: usize) -> bool {
    let mut index = from;
    while index < end {
        if bytes[index].is_ascii_alphanumeric() {
            return false;
        }
        index += 1;
    }
    true
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{MINOR_WORDS, UNIT_SYMBOLS, is_title_case};

    #[test]
    fn a_label_in_title_case_is_one() {
        for label in [
            "Save As",
            "Save _As",
            "Move to _Trash",
            "Show in Files",
            "Find and Replace",
            "Go Up",
            "Lines Up",
            "_Quit Without Saving",
            "Rotate Page to the Left (Anti-Clockwise)",
            "Show/Hide Hidden Files",
            "Delete %d Files",
            "%s Properties",
            "Open “%s”",
            "F5",
            "",
            "Zoom 100%",
            "Undo",
            "Copy Location",
        ] {
            assert!(is_title_case(label), "{label:?}");
        }
    }

    #[test]
    fn a_label_in_sentence_case_is_refused() {
        for label in [
            "Save with another name",
            "Select all",
            "New window",
            "Create new archive",
            "Move current or selected lines up",
            "the Start",
            "Start the",
            "Scan all Pages From Document Feeder",
            "Combine sides (reverse)",
            "Show/hide Hidden Files",
            "Go to _line",
            "Open (copy)",
        ] {
            assert!(!is_title_case(label), "{label:?}");
        }
    }

    #[test]
    fn a_minor_word_stays_lower_case_inside_alone() {
        for minor in MINOR_WORDS {
            assert!(is_title_case(&format!("Move {minor} Start")), "{minor}");
            assert!(
                !is_title_case(&format!("{minor} Start")),
                "{minor} at the start"
            );
            assert!(
                !is_title_case(&format!("Start {minor}")),
                "{minor} at the end"
            );
        }
        // A word that only begins as a minor one is no minor word.
        assert!(!is_title_case("Move into Start"));
        assert!(!is_title_case("Move ont Start"));
        assert!(!is_title_case("Move ofx Start"));
        // Closing punctuation after a minor word ends it.
        assert!(is_title_case("Move (in) Start"));
        assert!(!is_title_case("Move in1 Start"));
    }

    #[test]
    fn a_unit_after_a_figure_stays_as_its_symbol_is_written() {
        // A paper's name: the units of its sizes, the last word among them.
        assert!(is_title_case("10 \u{d7} 15 cm (4 \u{d7} 6 in)"));
        for unit in UNIT_SYMBOLS {
            assert!(is_title_case(&format!("Width 10 {unit}")), "{unit}");
            // Without a figure before it, a unit's symbol is a word.
            assert!(!is_title_case(&format!("Width in {unit}")), "{unit}");
            assert!(!is_title_case(&format!("{unit} Width")), "{unit}");
        }
        // After a figure, a word that is no unit is judged as any word.
        assert!(!is_title_case("Delete 10 files"));
        assert!(!is_title_case("Show 2 more"));
        assert!(!is_title_case("Width 10 cmx"));
    }

    #[test]
    fn title_case_is_judged_when_the_program_is_compiled() {
        const TITLE: bool = is_title_case("Save _As");
        const SENTENCE: bool = is_title_case("Save as new");
        assert_eq!((TITLE, SENTENCE), (true, false));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn capitalising_every_word_makes_title_case(words in proptest::collection::vec("[a-z][a-z]{0,6}", 1..6)) {
            let label: Vec<String> = words
                .iter()
                .map(|word| {
                    let mut letters = word.chars();
                    letters.next().map_or_else(String::new, |lead| {
                        lead.to_ascii_uppercase().to_string() + letters.as_str()
                    })
                })
                .collect();
            prop_assert!(is_title_case(&label.join(" ")));
        }

        #[test]
        fn a_lower_case_word_that_is_no_minor_one_is_refused(
            head in "[A-Z][a-z]{0,6}",
            word in "[a-z]{4,8}",
        ) {
            prop_assume!(!MINOR_WORDS.contains(&word.as_str()));
            let middle = format!("{head} {word} Start");
            let last = format!("{head} {word}");
            prop_assert!(!is_title_case(&middle));
            prop_assert!(!is_title_case(&last));
        }
    }
}
