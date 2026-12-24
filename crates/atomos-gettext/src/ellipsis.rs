// SPDX-License-Identifier: Apache-2.0

//! A message's trailing ellipsis dropped, in its identifier and in every
//! translation, so that a translation survives a port that drops it.
//!
//! An upstream button that opens a dialog says so with an ellipsis
//! (`Add A_larm…`). The atomos Desktop's buttons carry none (the owner's
//! rule of 2026-12-22, the rulebook R23.6), so the port's message is a new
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
//! there it is dropped too, the mnemonic kept where it is. Every form is
//! dropped, repeatedly and with the white space before it, until the text
//! ends in none, before such a mnemonic or after the text; so the result is
//! the same however often it is dropped again. Text that ends in no ellipsis
//! comes back as it is, white space included. A mnemonic's underscore is
//! never touched.

use std::borrow::Cow;

use crate::{Catalogue, Entry};

/// The forms of an ellipsis a translation ends in.
const FORMS: [&str; 4] = ["\u{2026}", "\u{22ef}", "...", "\u{ff0e}\u{ff0e}\u{ff0e}"];

/// `text` without its trailing ellipsis: every form dropped, each with the
/// white space before it, from the end of the text or from before a
/// mnemonic written apart at its end, until there is none.
#[must_use]
pub fn without_ellipsis(text: &str) -> Cow<'_, str> {
    let mut rest = Cow::Borrowed(text);
    while let Some(shorter) = shortened(&rest) {
        rest = Cow::Owned(shorter);
    }
    rest
}

/// `text` with one ellipsis dropped, at its end or before its mnemonic
/// written apart; `None` where it has none there.
fn shortened(text: &str) -> Option<String> {
    if let Some(shorter) = dropped(text) {
        return Some(shorter.to_owned());
    }
    let (label, mnemonic) = mnemonic_apart(text)?;
    let words = label.trim_end();
    let shorter = dropped(words)?;
    Some(format!("{shorter}{}{mnemonic}", &label[words.len()..]))
}

/// `text` without the ellipsis it ends in and the white space before it.
fn dropped(text: &str) -> Option<&str> {
    FORMS
        .iter()
        .find_map(|form| text.strip_suffix(form))
        .map(str::trim_end)
}

/// `text` split before the mnemonic it ends in, written apart in
/// parentheses, plain or full-width: `(_L)`, `（_L）`.
fn mnemonic_apart(text: &str) -> Option<(&str, &str)> {
    let mut last = text.char_indices().rev();
    let (_, close) = last.next()?;
    let (_, _key) = last.next()?;
    let (_, underscore) = last.next()?;
    let (open_at, open) = last.next()?;
    let parenthesised = matches!((open, close), ('(', ')') | ('\u{ff08}', '\u{ff09}'));
    (parenthesised && underscore == '_').then(|| text.split_at(open_at))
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

    use super::{FORMS, mnemonic_apart, without_ellipsis};
    use crate::{Catalogue, Entry};

    /// The white space a translation puts before its ellipsis: none, a
    /// space, a no-break space, a narrow no-break space, a thin space.
    const SPACES: [&str; 5] = ["", " ", "\u{a0}", "\u{202f}", "\u{2009}"];

    #[test]
    fn every_form_is_dropped_with_the_space_before_it() {
        for form in FORMS {
            for space in SPACES {
                let text = format!("Add A_larm{space}{form}");
                assert_eq!(without_ellipsis(&text), "Add A_larm", "{text:?}");
            }
        }
    }

    #[test]
    fn translations_lose_their_ellipsis_and_keep_their_mnemonic() {
        let rows = [
            ("Wecker hinzu_f\u{fc}gen …", "Wecker hinzu_f\u{fc}gen"),
            ("Ajouter une _alarme\u{202f}…", "Ajouter une _alarme"),
            (
                "\u{30a2}\u{30e9}\u{30fc}\u{30e0}\u{3092}\u{8ffd}\u{52a0}(_L)…",
                "\u{30a2}\u{30e9}\u{30fc}\u{30e0}\u{3092}\u{8ffd}\u{52a0}(_L)",
            ),
            (
                "\u{6dfb}\u{52a0}\u{95f9}\u{949f}(_L)……",
                "\u{6dfb}\u{52a0}\u{95f9}\u{949f}(_L)",
            ),
            (
                "\u{6dfb}\u{52a0}\u{4e16}\u{754c}\u{65f6}\u{949f}(_A)⋯",
                "\u{6dfb}\u{52a0}\u{4e16}\u{754c}\u{65f6}\u{949f}(_A)",
            ),
            ("Weltuhr _hinzuf\u{fc}gen … …", "Weltuhr _hinzuf\u{fc}gen"),
            ("Wait....", "Wait."),
            ("\u{8ffd}\u{52a0}．．．", "\u{8ffd}\u{52a0}"),
            // A mnemonic written apart after the label keeps its place.
            (
                "\u{30a2}\u{30e9}\u{30fc}\u{30e0}\u{3092}\u{8ffd}\u{52a0}…(_L)",
                "\u{30a2}\u{30e9}\u{30fc}\u{30e0}\u{3092}\u{8ffd}\u{52a0}(_L)",
            ),
            (
                "\u{6dfb}\u{52a0}\u{95f9}\u{949f}……（_L）",
                "\u{6dfb}\u{52a0}\u{95f9}\u{949f}（_L）",
            ),
            ("Add … (_A)", "Add (_A)"),
            ("Add…(_A)…", "Add(_A)"),
        ];
        for (translation, expected) in rows {
            assert_eq!(without_ellipsis(translation), expected, "{translation:?}");
        }
    }

    #[test]
    fn text_without_a_trailing_ellipsis_is_kept() {
        for text in [
            "",
            "_Start",
            "Add Alarm ",
            "… in the middle",
            "two..",
            "Done.",
            "(_L)",
            "a)",
            "\u{8ffd}\u{52a0}…(L)",
            "\u{8ffd}\u{52a0}…[_L)",
            "\u{8ffd}\u{52a0}…(_L]",
        ] {
            assert_eq!(without_ellipsis(text), text, "{text:?}");
        }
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
                entry(None, "Add A_larm…", &["Wecker hinzu_f\u{fc}gen …"]),
                entry(
                    Some("world"),
                    "_Add World Clock…",
                    &["Weltuhr _hinzuf\u{fc}gen …"],
                ),
            ],
        };
        let wanted = entry(None, "Add A_larm", &[""]);
        assert_eq!(
            catalogue.translations_without_ellipsis(&wanted),
            Some(vec![String::from("Wecker hinzu_f\u{fc}gen")])
        );
        let in_context = entry(Some("world"), "_Add World Clock", &[""]);
        assert_eq!(
            catalogue.translations_without_ellipsis(&in_context),
            Some(vec![String::from("Weltuhr _hinzuf\u{fc}gen")])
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
            let label = mnemonic_apart(&left).map_or(&*left, |(label, _)| label.trim_end());
            prop_assert!(FORMS.iter().all(|form| !left.ends_with(form) && !label.ends_with(form)), "{:?}", left);
            prop_assert!(left.len() <= text.len());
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
