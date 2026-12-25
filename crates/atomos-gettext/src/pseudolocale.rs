// SPDX-License-Identifier: Apache-2.0

//! The two pseudo-locales every window of the desktop is drawn in (the
//! rulebook's R9.7): a catalogue made from an app's template in which every
//! message is translated mechanically, so that a test sees, without a
//! translator and before one has worked, what a language will do to the
//! window -- a longer word cut, a message the code never looks up shown in
//! English, a layout that does not turn round for a language written from
//! right to left. The practice is the industry's (Microsoft's `qps-ploc`
//! and `qps-plocm`, Android's and Chromium's `en-XA` and `ar-XB`); the
//! tags are Android's, private-use regions of BCP 47.
//!
//! - [`Pseudolocale::Lengthened`], `en-XA`: every letter of the English
//!   replaced by an accented one of the same letter, so that no word of the
//!   source language is left, and the message put between `U+27E6` and
//!   `U+27E7` and padded with accented words to at least 1.4 times its
//!   length, the 40 % a translation into German or Finnish takes on
//!   average; the two brackets alone lengthen a short message, where
//!   translations lengthen most, by more.
//! - [`Pseudolocale::Mirrored`], `ar-XB`: each word written right to left
//!   by a right-to-left override, and the message between two right-to-left
//!   marks, so that the paragraph is one of a right-to-left language; its
//!   letters are the English ones, which a reader can still read backwards.
//!
//! What a program reads in a message is kept as it is written: printf's
//! placeholders (R9.2) -- and the conversions of the C library's and
//! GLib's time formats, which have printf's form --, Pango's markup tags
//! and its character references. An access key's underscore stays before
//! its letter. The fonts of the desktop's tests (`DejaVu Sans`, regular and
//! bold) draw every character the two write.

use crate::{Catalogue, Entry};

/// One of the two pseudo-locales.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Pseudolocale {
    /// Every message accented, bracketed and lengthened by at least 40 %:
    /// `en-XA`.
    Lengthened,
    /// Every message written from right to left: `ar-XB`.
    Mirrored,
}

/// The character a lengthened message begins with, `U+27E6` (mathematical
/// left white square bracket): no message of the desktop's has it.
const OPENING: char = '\u{27e6}';

/// The character a lengthened message ends with, `U+27E7`.
const CLOSING: char = '\u{27e7}';

/// The right-to-left mark a mirrored message begins and ends with: a
/// strong right-to-left character, which makes the paragraph one.
const RIGHT_TO_LEFT_MARK: char = '\u{200f}';

/// The right-to-left override a mirrored word begins with.
const RIGHT_TO_LEFT_OVERRIDE: char = '\u{202e}';

/// What ends an override: the pop directional formatting.
const POP_DIRECTIONAL_FORMATTING: char = '\u{202c}';

/// What a lengthened message is padded with, accented as its letters are.
const PADDING: &str = " lorem ipsum dolor sit amet";

/// The accented forms of `a` to `z`, in the Latin blocks `DejaVu Sans`
/// draws: each the letter with a mark -- an accent, a stroke, a hook, a
/// dot -- but `d`, `p` and `q`, which stand for themselves by a letter of
/// their shape, eth, thorn and `o` with ogonek (U+00F0, U+00FE, U+01EB).
const SMALL: [char; 26] = [
    '\u{e5}', '\u{180}', '\u{e7}', '\u{f0}', '\u{e9}', '\u{192}', '\u{11d}', '\u{125}', '\u{ee}',
    '\u{135}', '\u{137}', '\u{13c}', '\u{1e3f}', '\u{f1}', '\u{f6}', '\u{fe}', '\u{1eb}',
    '\u{155}', '\u{161}', '\u{163}', '\u{fb}', '\u{1e7d}', '\u{175}', '\u{1e8b}', '\u{fd}',
    '\u{17e}',
];

/// The accented forms of `A` to `Z`, as [`SMALL`]'s: `D`, `P` and `Q` by
/// eth, thorn and `O` with ogonek (U+00D0, U+00DE, U+01EA).
const CAPITAL: [char; 26] = [
    '\u{c5}', '\u{181}', '\u{c7}', '\u{d0}', '\u{c9}', '\u{191}', '\u{11c}', '\u{124}', '\u{ce}',
    '\u{134}', '\u{136}', '\u{13b}', '\u{1e3e}', '\u{d1}', '\u{d6}', '\u{de}', '\u{1ea}',
    '\u{154}', '\u{160}', '\u{162}', '\u{db}', '\u{1e7c}', '\u{174}', '\u{1e8a}', '\u{dd}',
    '\u{17d}',
];

/// The letters printf and the C library's time formats take as a length
/// before their conversion (`%ld`, `%hhu`).
const LENGTHS: &[u8] = b"hlLqjzZt";

/// The flags printf, glibc and GLib's time formats read after `%`; glibc's
/// `I` (the locale's digits, `%Id`) is one only before a letter, and the
/// time formats' 12-hour clock where none follows (`%I:%M`).
const FLAGS: &[u8] = b"-+ #0'_^";

/// The time formats' modifiers before a conversion's letter: the locale's
/// alternative era (`%Ey`) and its alternative digits or form (`%OB`).
const MODIFIERS: &[u8] = b"EO";

impl Pseudolocale {
    /// Both, in the order a test draws a window in them.
    pub const ALL: [Self; 2] = [Self::Lengthened, Self::Mirrored];

    /// Its language tag: Android's, a private-use region of BCP 47.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Lengthened => "en-XA",
            Self::Mirrored => "ar-XB",
        }
    }

    /// Whether the language is written from right to left, so that a
    /// window in it is laid out mirrored, as GTK lays out one in Arabic or
    /// Hebrew.
    #[must_use]
    pub const fn right_to_left(self) -> bool {
        matches!(self, Self::Mirrored)
    }

    /// `message` in the pseudo-locale.
    #[must_use]
    pub fn translated(self, message: &str) -> String {
        let mut written = String::with_capacity(message.len() * 3);
        match self {
            Self::Lengthened => {
                written.push(OPENING);
                for piece in pieces(message) {
                    match piece {
                        Piece::Kept(kept) => written.push_str(kept),
                        Piece::Text(text) => written.extend(text.chars().map(accented)),
                    }
                }
                let length = message.chars().count();
                let lengthened = length + (2 * length).div_ceil(5);
                let padding = lengthened.saturating_sub(length + 2);
                written.extend(PADDING.chars().cycle().take(padding).map(accented));
                written.push(CLOSING);
            }
            Self::Mirrored => {
                written.push(RIGHT_TO_LEFT_MARK);
                for piece in pieces(message) {
                    match piece {
                        Piece::Kept(kept) => written.push_str(kept),
                        Piece::Text(text) => overridden(text, &mut written),
                    }
                }
                written.push(RIGHT_TO_LEFT_MARK);
            }
        }
        written
    }

    /// `shown`, a text a window shows, as a person reading a test's finding
    /// in ASCII reads it: every accented letter plain again, the brackets
    /// `[` and `]`, the marks and overrides of a mirrored one left out, and
    /// any other character outside ASCII written `\u{..}`.
    #[must_use]
    pub fn plain(shown: &str) -> String {
        let marks = [
            RIGHT_TO_LEFT_MARK,
            RIGHT_TO_LEFT_OVERRIDE,
            POP_DIRECTIONAL_FORMATTING,
        ];
        let letters = ('a'..='z').zip(SMALL).chain(('A'..='Z').zip(CAPITAL));
        let mut written = String::with_capacity(shown.len());
        for character in shown.chars().filter(|character| !marks.contains(character)) {
            match character {
                OPENING => written.push('['),
                CLOSING => written.push(']'),
                _ if character.is_ascii() => written.push(character),
                _ => match letters
                    .clone()
                    .find_map(|(plain, accented)| (accented == character).then_some(plain))
                {
                    Some(plain) => written.push(plain),
                    None => written.extend(character.escape_unicode()),
                },
            }
        }
        written
    }

    /// Whether `shown`, a text a window shows, carries a message of the
    /// pseudo-locale: its opening bracket, or its right-to-left mark. A text
    /// without one shows no message of the app's catalogue.
    #[must_use]
    pub fn marked(self, shown: &str) -> bool {
        match self {
            Self::Lengthened => shown.contains(OPENING),
            Self::Mirrored => shown.contains(RIGHT_TO_LEFT_MARK),
        }
    }

    /// The pseudo-locale's catalogue of `template`, an app's `.pot`: its
    /// header, and every message of the template translated in each of the
    /// two forms the language has, as English has them.
    #[must_use]
    pub fn catalogue(self, template: &Catalogue) -> Catalogue {
        let header = Entry {
            translations: vec![format!(
                "Content-Type: text/plain; charset=UTF-8\nLanguage: {}\nPlural-Forms: nplurals=2; plural=(n != 1);\n",
                self.tag()
            )],
            ..Entry::default()
        };
        let messages = template
            .entries
            .iter()
            .filter(|entry| !entry.identifier.is_empty())
            .map(|entry| Entry {
                context: entry.context.clone(),
                identifier: entry.identifier.clone(),
                plural: entry.plural.clone(),
                translations: std::iter::once(&entry.identifier)
                    .chain(&entry.plural)
                    .map(|form| self.translated(form))
                    .collect(),
                fuzzy: false,
                comments: Vec::new(),
                notes: Vec::new(),
            });
        Catalogue {
            entries: std::iter::once(header).chain(messages).collect(),
        }
    }
}

/// A part of a message: what a program reads in it, kept as it is
/// written, or text, which the pseudo-locale writes its own way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Piece<'a> {
    /// A placeholder, a markup tag or a character reference.
    Kept(&'a str),
    /// Anything else.
    Text(&'a str),
}

/// `message` in its pieces, in order; together they are the message.
fn pieces(message: &str) -> Vec<Piece<'_>> {
    let mut found = Vec::new();
    let mut text_from = 0;
    let mut at = 0;
    while let Some(offset) = message[at..].find(['%', '<', '&']) {
        let start = at + offset;
        let rest = &message[start..];
        let read = match rest.as_bytes()[0] {
            b'%' => conversion(rest),
            b'<' => tag(rest),
            _ => reference(rest),
        };
        match read {
            Some(length) => {
                if text_from < start {
                    found.push(Piece::Text(&message[text_from..start]));
                }
                found.push(Piece::Kept(&rest[..length]));
                at = start + length;
                text_from = at;
            }
            None => at = start + 1,
        }
    }
    if text_from < message.len() {
        found.push(Piece::Text(&message[text_from..]));
    }
    found
}

/// How many bytes of `rest`, which starts with `%`, a conversion takes:
/// `%%`, or `%`, an argument's position (`2$`), flags, a width, a precision
/// (each a number or `*`), a length and the conversion's letter -- printf's
/// grammar, which the time formats of the C library and GLib (`%H`, `%-d`,
/// `%l`) share with their modifiers (`%OB`). None where no letter ends it.
fn conversion(rest: &str) -> Option<usize> {
    let bytes = rest.as_bytes();
    if bytes.get(1) == Some(&b'%') {
        return Some(2);
    }
    let digits = |from: usize| {
        bytes[from.min(bytes.len())..]
            .iter()
            .take_while(|byte| byte.is_ascii_digit())
            .count()
    };
    let mut at = 1;
    let position = digits(at);
    if position > 0 && bytes.get(at + position) == Some(&b'$') {
        at += position + 1;
    }
    let letter_at = |at: usize| bytes.get(at).is_some_and(u8::is_ascii_alphabetic);
    while bytes
        .get(at)
        .is_some_and(|byte| FLAGS.contains(byte) || (*byte == b'I' && letter_at(at + 1)))
    {
        at += 1;
    }
    let number = |at: usize| match bytes.get(at) {
        Some(b'*') => 1,
        _ => digits(at),
    };
    at += number(at);
    if bytes.get(at) == Some(&b'.') {
        at += 1;
        at += number(at);
    }
    if bytes.get(at).is_some_and(|byte| MODIFIERS.contains(byte)) && letter_at(at + 1) {
        return Some(at + 2);
    }
    let letters = bytes[at.min(bytes.len())..]
        .iter()
        .take_while(|byte| byte.is_ascii_alphabetic())
        .count();
    let lengths = bytes[at.min(bytes.len())..]
        .iter()
        .take(letters.saturating_sub(1).min(2))
        .take_while(|byte| LENGTHS.contains(byte))
        .count();
    (letters > 0).then_some(at + lengths + 1)
}

/// How many bytes of `rest`, which starts with `<`, a markup tag takes: up
/// to its `>`, where a letter, `/`, `!` or `?` follows the `<`.
fn tag(rest: &str) -> Option<usize> {
    let after = rest.as_bytes().get(1)?;
    if !(after.is_ascii_alphabetic() || matches!(after, b'/' | b'!' | b'?')) {
        return None;
    }
    rest.find('>').map(|end| end + 1)
}

/// How many bytes of `rest`, which starts with `&`, a character reference
/// takes: `&name;`, `&#N;` or `&#xN;`.
fn reference(rest: &str) -> Option<usize> {
    let bytes = rest.as_bytes();
    let (from, allowed): (usize, fn(&u8) -> bool) = match (bytes.get(1), bytes.get(2)) {
        (Some(b'#'), Some(b'x' | b'X')) => (3, u8::is_ascii_hexdigit),
        (Some(b'#'), _) => (2, u8::is_ascii_digit),
        _ => (1, u8::is_ascii_alphanumeric),
    };
    let length = bytes[from.min(bytes.len())..]
        .iter()
        .take_while(|byte| allowed(byte))
        .count();
    (length > 0 && bytes.get(from + length) == Some(&b';')).then_some(from + length + 1)
}

/// `letter` accented, where it is one of `a` to `z` or `A` to `Z`; any
/// other character as it is.
fn accented(letter: char) -> char {
    let small = ('a'..='z').zip(SMALL);
    let capital = ('A'..='Z').zip(CAPITAL);
    small
        .chain(capital)
        .find_map(|(plain, accented)| (plain == letter).then_some(accented))
        .unwrap_or(letter)
}

/// `text` written into `written` with each word -- letters, and an access
/// key's underscore -- in a right-to-left override of its own: the words
/// are drawn from right to left, and what lies between them, spaces and
/// punctuation, by the paragraph's direction.
fn overridden(text: &str, written: &mut String) {
    let mut in_word = false;
    for character in text.chars() {
        let of_word = character.is_alphabetic() || character == '_';
        if of_word && !in_word {
            written.push(RIGHT_TO_LEFT_OVERRIDE);
        } else if !of_word && in_word {
            written.push(POP_DIRECTIONAL_FORMATTING);
        }
        in_word = of_word;
        written.push(character);
    }
    if in_word {
        written.push(POP_DIRECTIONAL_FORMATTING);
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        CLOSING, OPENING, POP_DIRECTIONAL_FORMATTING, Piece, Pseudolocale, RIGHT_TO_LEFT_MARK,
        RIGHT_TO_LEFT_OVERRIDE, pieces,
    };
    use crate::{Catalogue, Entry, filled};

    /// Values that mark where each is filled in, in order: characters no
    /// message holds.
    const VALUES: [&str; 6] = [
        "\u{2460}", "\u{2461}", "\u{2462}", "\u{2463}", "\u{2464}", "\u{2465}",
    ];

    /// The values `message` is filled with, in the order the one filler of
    /// the desktop puts them in (R9.2).
    fn filled_values(message: &str) -> Vec<char> {
        filled(message, &VALUES)
            .chars()
            .filter(|character| ('\u{2460}'..='\u{2465}').contains(character))
            .collect()
    }

    /// Verifies: R9.7. Technique: partition. Oracle: specification.
    #[test]
    fn a_lengthened_message_is_accented_bracketed_and_padded() {
        // "Open _File\u{2026}": 11 characters, at least 16 lengthened -- the
        // brackets and three of the padding's.
        assert_eq!(
            Pseudolocale::Lengthened.translated("Open _File\u{2026}"),
            "\u{27e6}\u{d6}\u{fe}\u{e9}\u{f1} _\u{191}\u{ee}\u{13c}\u{e9}\u{2026} \u{13c}\u{f6}\u{27e7}"
        );
        // Every letter of the alphabet has its accented form, none an ASCII
        // letter.
        let alphabet = Pseudolocale::Lengthened
            .translated("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ");
        assert!(!alphabet.chars().any(|letter| letter.is_ascii_alphabetic()));
        // Two characters are lengthened by the brackets alone, to twice.
        assert_eq!(
            Pseudolocale::Lengthened.translated("OK"),
            "\u{27e6}\u{d6}\u{136}\u{27e7}"
        );
        assert_eq!(Pseudolocale::Lengthened.translated(""), "\u{27e6}\u{27e7}");
    }

    /// Verifies: R9.7, R9.2. Technique: syntax. Oracle: specification.
    #[test]
    fn what_a_program_reads_in_a_message_is_kept_as_written() {
        let rows: [(&str, &[&str]); 21] = [
            ("%d files", &["%d"]),
            ("%2$s of %1$s", &["%2$s", "%1$s"]),
            ("100%%", &["%%"]),
            ("%u:%02u.%02u", &["%u", "%02u", "%02u"]),
            ("%.1f km/h", &["%.1f"]),
            ("Copying %'d files", &["%'d"]),
            ("%Id of %Iu", &["%Id", "%Iu"]),
            ("%lu bytes", &["%lu"]),
            ("%l:%M %p", &["%l", "%M", "%p"]),
            ("%-d %B %Y", &["%-d", "%B", "%Y"]),
            // The time formats' modifiers, and their 12-hour clock, which
            // glibc's printf reads as a flag only before a letter.
            ("%OB %Y", &["%OB", "%Y"]),
            ("%Ey, %-Od", &["%Ey", "%-Od"]),
            ("%I:%M %p", &["%I", "%M", "%p"]),
            ("at %I", &["%I"]),
            ("%*d and %.*s", &["%*d", "%.*s"]),
            (
                "<b>%s</b> &amp; &#8230; &#x2026;",
                &["<b>", "%s", "</b>", "&amp;", "&#8230;", "&#x2026;"],
            ),
            (
                "<a href=\"%1$s\">%2$s</a>.",
                &["<a href=\"%1$s\">", "%2$s", "</a>"],
            ),
            // printf reads a space as a flag: "50% of" holds the octal
            // conversion `% o`, as `msgfmt --check-format` says of it.
            ("50% of", &["% o"]),
            // Neither a tag nor a reference nor a conversion: text.
            ("a < b & c; 50%, or %", &[]),
            ("&; &#; &#x; &bad", &[]),
            ("<unclosed", &[]),
        ];
        for (message, kept) in rows {
            let found: Vec<&str> = pieces(message)
                .into_iter()
                .filter_map(|piece| match piece {
                    Piece::Kept(kept) => Some(kept),
                    Piece::Text(_) => None,
                })
                .collect();
            assert_eq!(found, kept, "{message}");
        }
        assert_eq!(
            Pseudolocale::Lengthened.translated("<b>%s</b>"),
            "\u{27e6}<b>%s</b> \u{13c}\u{27e7}"
        );
    }

    /// Verifies: R9.7. Technique: partition. Oracle: specification.
    #[test]
    fn a_mirrored_message_overrides_each_word_between_two_marks() {
        assert_eq!(
            Pseudolocale::Mirrored.translated("Open %s, _now!"),
            "\u{200f}\u{202e}Open\u{202c} %s, \u{202e}_now\u{202c}!\u{200f}"
        );
        assert_eq!(
            Pseudolocale::Mirrored.translated("2 + 2"),
            "\u{200f}2 + 2\u{200f}"
        );
        assert!(Pseudolocale::Mirrored.right_to_left());
        assert!(!Pseudolocale::Lengthened.right_to_left());
        assert_eq!(Pseudolocale::ALL.map(Pseudolocale::tag), ["en-XA", "ar-XB"]);
    }

    /// Verifies: R9.7. Technique: partition. Oracle: specification.
    #[test]
    fn a_shown_text_is_marked_where_it_carries_a_message_of_the_pseudo_locale() {
        for pseudolocale in Pseudolocale::ALL {
            let shown = format!("{} README.txt", pseudolocale.translated("Saved"));
            assert!(pseudolocale.marked(&shown), "{pseudolocale:?}");
            assert!(!pseudolocale.marked("Saved README.txt"), "{pseudolocale:?}");
            assert!(!pseudolocale.marked("12:30"), "{pseudolocale:?}");
        }
    }

    /// Verifies: R9.7. Technique: partition. Oracle: specification.
    #[test]
    fn a_shown_text_is_read_back_in_ascii() {
        let lengthened = Pseudolocale::Lengthened.translated("Open _File\u{2026}");
        assert_eq!(Pseudolocale::plain(&lengthened), "[Open _File\\u{2026} lo]");
        let alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
        assert_eq!(
            Pseudolocale::plain(&Pseudolocale::Lengthened.translated(alphabet)),
            format!("[{alphabet} lorem ipsum dolor ]")
        );
        let mirrored = Pseudolocale::Mirrored.translated("Open %s, _now!");
        assert_eq!(Pseudolocale::plain(&mirrored), "Open %s, _now!");
        assert_eq!(Pseudolocale::plain("\u{5d0}"), "\\u{5d0}");
    }

    /// Verifies: R9.7, R9.5. Technique: partition. Oracle: specification.
    #[test]
    fn the_catalogue_translates_every_message_of_its_template_in_both_forms() {
        let message = |identifier: &str| Entry {
            identifier: identifier.to_owned(),
            translations: vec![String::new()],
            ..Entry::default()
        };
        let template = Catalogue {
            entries: vec![
                message(""),
                message("File"),
                Entry {
                    context: Some("verb".to_owned()),
                    ..message("Open")
                },
                Entry {
                    plural: Some("%d files".to_owned()),
                    translations: vec![String::new(), String::new()],
                    notes: vec!["Translators: a count".to_owned()],
                    ..message("%d file")
                },
            ],
        };
        for pseudolocale in Pseudolocale::ALL {
            let catalogue = pseudolocale.catalogue(&template);
            // R9.5's own judge: nothing of the template is left untranslated.
            assert_eq!(catalogue.untranslated(&template), Vec::<&Entry>::new());
            assert_eq!(catalogue.plural_forms(), Some(2));
            assert_eq!(catalogue.header("Language"), Some(pseudolocale.tag()));
            assert_eq!(
                catalogue.header("Content-Type"),
                Some("text/plain; charset=UTF-8")
            );
            let plural = &catalogue.entries[3];
            assert_eq!(
                plural.translations,
                [
                    pseudolocale.translated("%d file"),
                    pseudolocale.translated("%d files")
                ]
            );
            assert_eq!(catalogue.entries[2].context.as_deref(), Some("verb"));
            assert_eq!(catalogue.entries.len(), 4);
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: R9.7, R9.2. Technique: property. Oracle: invariant.
        #[test]
        fn a_lengthened_message_is_at_least_1_4_times_as_long_and_fills_as_its_original(
            message in "[a-zA-Z0-9%<>&;#$./'*_ \u{e9}\u{2026}-]{0,48}"
        ) {
            let written = Pseudolocale::Lengthened.translated(&message);
            let (length, lengthened) = (message.chars().count(), written.chars().count());
            prop_assert!(5 * lengthened >= 7 * length, "{length} to {lengthened}");
            prop_assert!(written.starts_with(OPENING) && written.ends_with(CLOSING));
            prop_assert_eq!(filled_values(&written), filled_values(&message));
        }

        /// Verifies: R9.7, R9.2. Technique: property. Oracle: relation.
        #[test]
        fn a_mirrored_message_without_its_marks_is_its_original(
            message in "[a-zA-Z0-9%<>&;#$./'*_ \u{e9}\u{5d0}\u{2026}-]{0,48}"
        ) {
            let written = Pseudolocale::Mirrored.translated(&message);
            let marks = [RIGHT_TO_LEFT_MARK, RIGHT_TO_LEFT_OVERRIDE, POP_DIRECTIONAL_FORMATTING];
            let unmarked: String = written.chars().filter(|character| !marks.contains(character)).collect();
            prop_assert_eq!(&unmarked, &message);
            prop_assert!(written.starts_with(RIGHT_TO_LEFT_MARK) && written.ends_with(RIGHT_TO_LEFT_MARK));
            prop_assert_eq!(
                written.matches(RIGHT_TO_LEFT_OVERRIDE).count(),
                written.matches(POP_DIRECTIONAL_FORMATTING).count()
            );
            prop_assert_eq!(filled_values(&written), filled_values(&message));
        }
    }
}
