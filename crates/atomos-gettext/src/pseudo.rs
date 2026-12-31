// SPDX-License-Identifier: Apache-2.0

//! The two test languages every window is drawn in besides a real one
//! (CONTRIBUTING's quality table, `localisation`; roadmap M0.141; decision
//! 0393's plan: "the pseudo-locale that lengthens and mirrors becomes a
//! test language of the library"): catalogues made from a template, every
//! message translated, so that a string the code shows untranslated stands
//! out as English, a string cut stands out by its lost end, and a layout
//! that does not turn for a right-to-left language stands out mirrored.
//!
//! - [`lengthened`]: each message between brackets, with a tail of middle
//!   dots after it, so that every translation is at least two fifths longer
//!   than its original -- as German and Finnish run longer than English --
//!   and its end, the closing bracket, shows where it is cut;
//! - [`mirrored`]: each message set right to left, between Unicode's
//!   right-to-left override and its pop (U+202E, U+202C), so that it reads
//!   backwards where it is laid out left to right.
//!
//! The message's own text is kept whole inside, its `printf` placeholders,
//! its access key's underscore and its markup among it: the catalogue is
//! filled and shown as a real one is. Its plural rule is the Germanic one.

use crate::{Catalogue, Entry};

/// The fields of a test language's catalogue's header: its charset and its
/// plural rule, the Germanic one.
const TEST_LANGUAGE_FIELDS: &str =
    "Content-Type: text/plain; charset=UTF-8\nPlural-Forms: nplurals=2; plural=(n != 1);\n";

/// The right-to-left override (RLO).
const OVERRIDE: char = '\u{202e}';

/// The end of an override (POP DIRECTIONAL FORMATTING).
const POP: char = '\u{202c}';

/// The character a lengthened message's tail is made of.
const TAIL: char = '\u{b7}';

/// `text` lengthened: between brackets, a space and a tail after it of
/// two fifths of its characters, rounded up -- so that it is at least two
/// fifths longer, and one character more for an empty text.
#[must_use]
pub fn lengthen(text: &str) -> String {
    let characters = text.chars().count();
    let tail = (characters * 2).div_ceil(5).max(1);
    let mut lengthened = String::with_capacity(text.len() + tail * 2 + 3);
    lengthened.push('[');
    lengthened.push_str(text);
    lengthened.push(' ');
    lengthened.extend(std::iter::repeat_n(TAIL, tail));
    lengthened.push(']');
    lengthened
}

/// `text` mirrored: between the right-to-left override and its pop.
#[must_use]
pub fn mirror(text: &str) -> String {
    format!("{OVERRIDE}{text}{POP}")
}

/// The catalogue of `template` with every message translated by `made`:
/// the singular form from the identifier, the plural from its plural.
fn translated(template: &Catalogue, made: fn(&str) -> String) -> Catalogue {
    let header = Entry {
        translations: vec![TEST_LANGUAGE_FIELDS.to_owned()],
        ..Entry::default()
    };
    let entries = template
        .entries
        .iter()
        .filter(|entry| !entry.identifier.is_empty())
        .map(|entry| Entry {
            context: entry.context.clone(),
            identifier: entry.identifier.clone(),
            plural: entry.plural.clone(),
            translations: std::iter::once(&entry.identifier)
                .chain(&entry.plural)
                .map(|text| made(text))
                .collect(),
            ..Entry::default()
        });
    Catalogue {
        entries: std::iter::once(header).chain(entries).collect(),
    }
}

/// The lengthening test language's catalogue of `template`: every message
/// [`lengthen`]ed.
#[must_use]
pub fn lengthened(template: &Catalogue) -> Catalogue {
    translated(template, lengthen)
}

/// The mirroring test language's catalogue of `template`: every message
/// [`mirror`]ed.
#[must_use]
pub fn mirrored(template: &Catalogue) -> Catalogue {
    translated(template, mirror)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{lengthen, lengthened, mirror, mirrored};
    use crate::{Catalogue, Entry, filled};

    fn template() -> Catalogue {
        Catalogue {
            entries: vec![
                Entry {
                    translations: vec!["Content-Type: text/plain; charset=CHARSET\n".to_owned()],
                    ..Entry::default()
                },
                Entry {
                    identifier: "_Open".to_owned(),
                    translations: vec![String::new()],
                    ..Entry::default()
                },
                Entry {
                    context: Some("shortcut window".to_owned()),
                    identifier: "Copy %s to <b>%2$s</b>".to_owned(),
                    translations: vec![String::new()],
                    ..Entry::default()
                },
                Entry {
                    identifier: "%d file".to_owned(),
                    plural: Some("%d files".to_owned()),
                    translations: vec![String::new(), String::new()],
                    ..Entry::default()
                },
            ],
        }
    }

    /// Verifies: R9.5. Technique: scenario -- a template with an access
    /// key, markup, placeholders, a context and a plural. Oracle: the
    /// template: every message translated, its text whole inside.
    #[test]
    fn every_message_of_the_template_is_translated_in_both_test_languages() {
        let template = template();
        for (made, one) in [
            (lengthened(&template), lengthen as fn(&str) -> String),
            (mirrored(&template), mirror),
        ] {
            assert_eq!(made.untranslated(&template), Vec::<&crate::Entry>::new());
            assert_eq!(
                made.plural_rule().map(|rule| rule.map(|rule| rule.forms())),
                Some(Ok(2))
            );
            let files = made
                .find(None, "%d file")
                .map(|entry| entry.translations.clone());
            assert_eq!(files, Some(vec![one("%d file"), one("%d files")]));
        }
        assert_eq!(lengthen("_Open"), "[_Open \u{b7}\u{b7}]");
        assert_eq!(lengthen(""), "[ \u{b7}]");
        assert_eq!(mirror("_Open"), "\u{202e}_Open\u{202c}");
        // Filled as a real catalogue is: the placeholders kept.
        let copy = lengthen("Copy %s to <b>%2$s</b>");
        assert_eq!(
            filled(&copy, &["a", "b"]),
            "[Copy a to <b>b</b> \u{b7}\u{b7}\u{b7}\u{b7}\u{b7}\u{b7}\u{b7}\u{b7}\u{b7}]"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: R9.5. Technique: property-based -- any text. Oracle:
        /// the bound M0.141 sets: at least two fifths longer, the text whole
        /// inside.
        #[test]
        fn a_lengthened_text_is_two_fifths_longer_and_holds_the_text(text in ".{0,60}") {
            let made = lengthen(&text);
            let characters = text.chars().count();
            prop_assert!(made.chars().count() * 5 >= characters * 7);
            prop_assert!(made.contains(text.as_str()));
            prop_assert!(mirror(&text).contains(text.as_str()));
        }
    }
}
