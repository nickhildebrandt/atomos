// SPDX-License-Identifier: MIT OR Apache-2.0

//! A text's trailing ellipsis: found, and dropped from a message's
//! identifier and from every translation, so that a translation survives a
//! port that drops it.
//!
//! An upstream button that opens a dialog says so with an ellipsis
//! (`Add Pr_inter…`). The atomos Desktop's commands -- a button, a menu's
//! entry, a dialog's response, a shortcut's name -- carry none (the owner's
//! rules of 2026-12-22, the rulebook R23.6), so the port's message is a new
//! one, and a catalogue merged by context and identifier alone would leave
//! it untranslated in every language. Reusing upstream's words wherever
//! they fit (R9.5) means taking upstream's translation of the message with
//! the ellipsis and dropping the ellipsis from it.
//!
//! Translators write the ellipsis in several forms: the character `…`, the
//! midline `⋯` some East Asian catalogues use, three full stops, and three
//! full-width full stops. Some put a space before it, plain or no-break --
//! the French and German conventions. Some double it, as Chinese
//! typography does (`……`). A catalogue whose mnemonics are written apart,
//! after the label -- the Japanese and Chinese convention, `(_L)` -- puts
//! the ellipsis before that mnemonic (the label, `…`, then `(_L)`), and
//! there it is found and dropped too, the mnemonic kept where it is.
//!
//! One definition finds a text's trailing ellipsis and where it lies;
//! [`ends_in_ellipsis`] says whether a text ends in one, a `const fn`, so
//! that the desktop kit's label refuses an ellipsis when the program is
//! compiled. [`without_ellipsis`] drops what it finds,
//! with the white space before it, until the text ends in none; so the
//! result is the same however often it is dropped again. Text that ends in
//! no ellipsis comes back as it is, white space included. A mnemonic's
//! underscore is never touched.

use std::borrow::Cow;

use crate::{Catalogue, Entry};

/// The forms of an ellipsis a text ends in.
const FORMS: [&str; 4] = ["\u{2026}", "\u{22ef}", "...", "\u{ff0e}\u{ff0e}\u{ff0e}"];

/// Whether `text` ends in an ellipsis: at its end, or before a mnemonic
/// written apart at its end, in any of the forms translators write it.
#[must_use]
pub const fn ends_in_ellipsis(text: &str) -> bool {
    trailing(text.as_bytes()).is_some()
}

/// `text` without its trailing ellipsis: every form dropped, each with the
/// white space before it, from the end of the text or from before a
/// mnemonic written apart at its end, until there is none.
#[must_use]
pub fn without_ellipsis(text: &str) -> Cow<'_, str> {
    let mut rest = Cow::Borrowed(text);
    while let Some((start, end)) = trailing(rest.as_bytes()) {
        rest = Cow::Owned(format!("{}{}", &rest[..start], &rest[end..]));
    }
    rest
}

/// Where the ellipsis `text` ends in lies, as the byte offsets of the
/// white space before it and of its end: at the end of the text, or before
/// a mnemonic written apart at its end, the white space between them
/// kept. `None` where it ends in none.
const fn trailing(text: &[u8]) -> Option<(usize, usize)> {
    if let Some(start) = ellipsis_before(text, text.len()) {
        return Some((start, text.len()));
    }
    let Some(open) = mnemonic_apart(text) else {
        return None;
    };
    let end = trimmed(text, open);
    match ellipsis_before(text, end) {
        Some(start) => Some((start, end)),
        None => None,
    }
}

/// Where the white space begins before the ellipsis `text[..end]` ends
/// in; `None` where it ends in none.
const fn ellipsis_before(text: &[u8], end: usize) -> Option<usize> {
    let mut form = 0;
    while form < FORMS.len() {
        let written = FORMS[form].as_bytes();
        if ends_with(text, end, written) {
            return Some(trimmed(text, end - written.len()));
        }
        form += 1;
    }
    None
}

/// Whether `text[..end]` ends with `suffix`.
const fn ends_with(text: &[u8], end: usize, suffix: &[u8]) -> bool {
    if suffix.len() > end {
        return false;
    }
    let start = end - suffix.len();
    let mut index = 0;
    while index < suffix.len() {
        if text[start + index] != suffix[index] {
            return false;
        }
        index += 1;
    }
    true
}

/// `end` moved back over the white space `text[..end]` ends in.
const fn trimmed(text: &[u8], end: usize) -> usize {
    let mut end = end;
    while let Some((start, scalar)) = before(text, end) {
        if !matches!(char::from_u32(scalar), Some(character) if character.is_whitespace()) {
            break;
        }
        end = start;
    }
    end
}

/// Where the mnemonic `text` ends in begins, written apart in
/// parentheses, plain or full-width: `(_L)`, `（_L）`.
const fn mnemonic_apart(text: &[u8]) -> Option<usize> {
    let Some((close_at, close)) = before(text, text.len()) else {
        return None;
    };
    let Some((key_at, _key)) = before(text, close_at) else {
        return None;
    };
    let Some((underscore_at, underscore)) = before(text, key_at) else {
        return None;
    };
    let Some((open_at, open)) = before(text, underscore_at) else {
        return None;
    };
    let plain = open == '(' as u32 && close == ')' as u32;
    let full_width = open == '\u{ff08}' as u32 && close == '\u{ff09}' as u32;
    if (plain || full_width) && underscore == '_' as u32 {
        Some(open_at)
    } else {
        None
    }
}

/// The Unicode scalar value of the character `text[..end]` ends in, with
/// the offset it begins at; `None` where `end` is 0. `text` is UTF-8 and
/// `end` on a character's boundary, as every caller's offset is: the
/// character is its lead byte and the continuation bytes after it, six
/// bits each, the lead byte giving the bits its length leaves it.
const fn before(text: &[u8], end: usize) -> Option<(usize, u32)> {
    if end == 0 {
        return None;
    }
    let mut start = end - 1;
    while start > 0 && text[start] & 0xc0 == 0x80 {
        start -= 1;
    }
    let length = end - start;
    if length == 1 {
        return Some((start, text[start] as u32));
    }
    // A lead byte of a character of `length` bytes is `length` ones, a
    // zero, then the character's bits.
    let mut scalar = (text[start] & (0xff >> (length + 1))) as u32;
    let mut index = start + 1;
    while index < end {
        scalar = (scalar << 6) | (text[index] & 0x3f) as u32;
        index += 1;
    }
    Some((start, scalar))
}

impl Catalogue {
    /// The translations of `wanted`, taken from upstream's message that
    /// ends in an ellipsis the port dropped, each form without its own
    /// ellipsis.
    ///
    /// The upstream message must have `wanted`'s context, an identifier
    /// other than `wanted`'s that is `wanted`'s once its ellipsis is
    /// dropped, the same plural likewise, and a complete translation
    /// ([`Entry::translated`]). Where no message matches, this is `None`,
    /// and so it is where upstream's translation is fuzzy or not complete.
    #[must_use]
    pub fn translations_without_ellipsis(&self, wanted: &Entry) -> Option<Vec<String>> {
        self.entries
            .iter()
            .find(|message| {
                message.context == wanted.context
                    && message.identifier != wanted.identifier
                    && without_ellipsis(&message.identifier) == wanted.identifier
                    && message.plural.as_deref().map(without_ellipsis).as_deref()
                        == wanted.plural.as_deref()
                    && message.translated()
            })
            .map(|message| {
                message
                    .translations
                    .iter()
                    .map(|form| without_ellipsis(form).into_owned())
                    .collect()
            })
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{FORMS, ends_in_ellipsis, mnemonic_apart, without_ellipsis};
    use crate::{Catalogue, Entry};

    /// The white space a translation puts before its ellipsis: none, a
    /// space, a no-break space, a narrow no-break space, a thin space.
    const SPACES: [&str; 5] = ["", " ", "\u{a0}", "\u{202f}", "\u{2009}"];

    #[test]
    fn every_form_is_dropped_with_the_space_before_it() {
        for form in FORMS {
            for space in SPACES {
                let text = format!("Add Pr_inter{space}{form}");
                assert!(ends_in_ellipsis(&text), "{text:?}");
                assert_eq!(without_ellipsis(&text), "Add Pr_inter", "{text:?}");
            }
        }
    }

    #[test]
    fn translations_lose_their_ellipsis_and_keep_their_mnemonic() {
        let rows = [
            (
                "Drucker hinzu_f\u{fc}gen \u{2026}",
                "Drucker hinzu_f\u{fc}gen",
            ),
            (
                "Ajouter une _imprimante\u{202f}\u{2026}",
                "Ajouter une _imprimante",
            ),
            (
                "\u{30d7}\u{30ea}\u{30f3}\u{30bf}\u{30fc}\u{3092}\u{8ffd}\u{52a0}(_I)…",
                "\u{30d7}\u{30ea}\u{30f3}\u{30bf}\u{30fc}\u{3092}\u{8ffd}\u{52a0}(_I)",
            ),
            (
                "\u{6dfb}\u{52a0}\u{6253}\u{5370}\u{673a}(_I)……",
                "\u{6dfb}\u{52a0}\u{6253}\u{5370}\u{673a}(_I)",
            ),
            (
                "\u{6dfb}\u{52a0}\u{4f4d}\u{7f6e}(_A)⋯",
                "\u{6dfb}\u{52a0}\u{4f4d}\u{7f6e}(_A)",
            ),
            (
                "Ort _hinzuf\u{fc}gen \u{2026} \u{2026}",
                "Ort _hinzuf\u{fc}gen",
            ),
            ("Wait....", "Wait."),
            ("\u{8ffd}\u{52a0}．．．", "\u{8ffd}\u{52a0}"),
            // A mnemonic written apart after the label keeps its place.
            (
                "\u{30d7}\u{30ea}\u{30f3}\u{30bf}\u{30fc}\u{3092}\u{8ffd}\u{52a0}…(_I)",
                "\u{30d7}\u{30ea}\u{30f3}\u{30bf}\u{30fc}\u{3092}\u{8ffd}\u{52a0}(_I)",
            ),
            (
                "\u{6dfb}\u{52a0}\u{6253}\u{5370}\u{673a}……（_I）",
                "\u{6dfb}\u{52a0}\u{6253}\u{5370}\u{673a}（_I）",
            ),
            ("Add … (_A)", "Add (_A)"),
            ("Add…(_A)…", "Add(_A)"),
        ];
        for (translation, expected) in rows {
            assert!(ends_in_ellipsis(translation), "{translation:?}");
            assert_eq!(without_ellipsis(translation), expected, "{translation:?}");
        }
    }

    #[test]
    fn text_without_a_trailing_ellipsis_is_kept() {
        for text in [
            "",
            "_Start",
            "Add Printer ",
            "… in the middle",
            "two..",
            "Done.",
            "(_L)",
            "a)",
            "\u{8ffd}\u{52a0}…(L)",
            "\u{8ffd}\u{52a0}…[_L)",
            "\u{8ffd}\u{52a0}…(_L]",
        ] {
            assert!(!ends_in_ellipsis(text), "{text:?}");
            assert_eq!(without_ellipsis(text), text, "{text:?}");
        }
    }

    #[test]
    fn characters_of_every_length_are_read_before_an_ellipsis_and_a_mnemonic() {
        // One, two, three and four bytes before the ellipsis, the key of a
        // mnemonic written apart of four, and a space of three.
        for (text, expected) in [
            ("a\u{2026}", "a"),
            ("\u{fc}\u{2026}", "\u{fc}"),
            ("\u{8ffd}\u{2026}", "\u{8ffd}"),
            ("\u{1f642}\u{2026}", "\u{1f642}"),
            ("\u{1f642}\u{2026}(_\u{1f642})", "\u{1f642}(_\u{1f642})"),
            ("\u{1f642}\u{2009}\u{2026}", "\u{1f642}"),
        ] {
            assert!(ends_in_ellipsis(text), "{text:?}");
            assert_eq!(without_ellipsis(text), expected, "{text:?}");
        }
        assert!(!ends_in_ellipsis("\u{1f642}"));
    }

    #[test]
    fn an_ellipsis_is_found_when_the_program_is_compiled() {
        const LABEL: bool = ends_in_ellipsis("_Open");
        const DIALOG: bool = ends_in_ellipsis("_Open\u{2026}");
        const APART: bool = ends_in_ellipsis("\u{958b}\u{304f}\u{2026}\u{ff08}_O\u{ff09}");
        assert_eq!((LABEL, DIALOG, APART), (false, true, true));
    }

    /// A message, with its context, identifier and translations.
    fn entry(context: Option<&str>, identifier: &str, translations: &[&str]) -> Entry {
        Entry {
            context: context.map(str::to_owned),
            identifier: identifier.to_owned(),
            translations: translations.iter().map(|form| (*form).to_owned()).collect(),
            ..Entry::default()
        }
    }

    #[test]
    fn upstream_s_translation_is_taken_without_its_ellipsis() {
        let catalogue = Catalogue {
            entries: vec![
                entry(None, "", &["Language: de\n"]),
                entry(
                    None,
                    "Add Pr_inter\u{2026}",
                    &["Drucker hinzu_f\u{fc}gen \u{2026}"],
                ),
                entry(
                    Some("places"),
                    "_Add Location\u{2026}",
                    &["Ort _hinzuf\u{fc}gen \u{2026}"],
                ),
            ],
        };
        let wanted = entry(None, "Add Pr_inter", &[""]);
        assert_eq!(
            catalogue.translations_without_ellipsis(&wanted),
            Some(vec![String::from("Drucker hinzu_f\u{fc}gen")])
        );
        let in_context = entry(Some("places"), "_Add Location", &[""]);
        assert_eq!(
            catalogue.translations_without_ellipsis(&in_context),
            Some(vec![String::from("Ort _hinzuf\u{fc}gen")])
        );
    }

    #[test]
    fn only_a_matching_complete_translation_is_taken() {
        let mut fuzzy = entry(None, "_Open…", &["_\u{d6}ffnen …"]);
        fuzzy.fuzzy = true;
        let catalogue = Catalogue {
            entries: vec![
                entry(Some("menu"), "_Rename…", &["_Umbenennen …"]),
                fuzzy,
                entry(None, "_Export…", &[""]),
                entry(None, "_Copy", &["_Kopieren"]),
            ],
        };
        // Another context, a fuzzy or an empty translation, and the same
        // identifier, which has no ellipsis to drop.
        for (context, identifier) in [
            (None, "_Rename"),
            (None, "_Open"),
            (None, "_Export"),
            (None, "_Copy"),
            (Some("menu"), "_Copy"),
        ] {
            let wanted = entry(context, identifier, &[""]);
            assert_eq!(
                catalogue.translations_without_ellipsis(&wanted),
                None,
                "{identifier}"
            );
        }
    }

    #[test]
    fn a_plural_message_loses_the_ellipsis_of_every_form() {
        let mut upstream = entry(
            None,
            "Delete %d File…",
            &["%d Datei l\u{f6}schen …", "%d Dateien l\u{f6}schen …"],
        );
        upstream.plural = Some(String::from("Delete %d Files…"));
        let catalogue = Catalogue {
            entries: vec![upstream],
        };
        let mut wanted = entry(None, "Delete %d File", &["", ""]);
        wanted.plural = Some(String::from("Delete %d Files"));
        assert_eq!(
            catalogue.translations_without_ellipsis(&wanted),
            Some(vec![
                String::from("%d Datei l\u{f6}schen"),
                String::from("%d Dateien l\u{f6}schen")
            ])
        );
        // A message without a plural is not the plural one's.
        let single = entry(None, "Delete %d File", &[""]);
        assert_eq!(catalogue.translations_without_ellipsis(&single), None);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn dropping_the_ellipsis_twice_drops_nothing_more(text in "(.|…|⋯|\\.|．| |\\(_.\\)){0,24}") {
            let once = without_ellipsis(&text);
            let twice = without_ellipsis(&once);
            prop_assert_eq!(twice.as_ref(), once.as_ref());
        }

        #[test]
        fn what_is_left_ends_in_no_ellipsis(text in "(.|…|⋯|\\.|．| |\\(_.\\)){0,24}") {
            let left = without_ellipsis(&text);
            let label = mnemonic_apart(left.as_bytes())
                .map_or(&*left, |open| left[..open].trim_end());
            prop_assert!(FORMS.iter().all(|form| !left.ends_with(form) && !label.ends_with(form)), "{:?}", left);
            prop_assert!(!ends_in_ellipsis(&left), "{:?}", left);
            prop_assert!(left.len() <= text.len());
        }

        #[test]
        fn a_text_ends_in_an_ellipsis_exactly_where_one_is_dropped(text in "(.|…|⋯|\\.|．| |\\(_.\\)){0,24}") {
            prop_assert_eq!(ends_in_ellipsis(&text), without_ellipsis(&text) != text, "{:?}", text);
        }

        #[test]
        fn an_ellipsis_added_is_dropped_again(
            base in ".{0,16}",
            form in 0..FORMS.len(),
            space in 0..SPACES.len(),
        ) {
            let added = format!("{base}{}{}", SPACES[space], FORMS[form]);
            prop_assert_eq!(without_ellipsis(&added), without_ellipsis(base.trim_end()));
        }
    }
}
