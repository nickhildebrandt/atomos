// SPDX-License-Identifier: Apache-2.0

//! An app's desktop entry with its translations merged in, as GNU gettext's
//! `msgfmt --desktop` merges them -- written by atomos's own code, since no
//! build of atomos's runs a program (§3, decision 0105), and held to
//! `msgfmt` byte for byte by an oracle test over every app's template.
//!
//! The template is read by the one reader of desktop entries
//! (`atomos_desktop_entry::entry`, decision 0342), held to the Desktop
//! Entry Specification, and written back by its writer: a key's line
//! `Key=value` -- the blanks around `=` dropped, the value as it was
//! written -- as `msgfmt` 0.23 writes it, and every other line as it was
//! but where the writer normalises it and `msgfmt` copies it as it stands:
//! the blanks before a comment or a group's header and after the header, a
//! line of blanks alone, a carriage return before a line feed, a last line
//! without its line feed. No app's template holds such a line; the oracle
//! test's equality holds for the templates as they are. Before the line of each
//! key a translation gives a value of (`entry::Localised`: `Name`,
//! `GenericName`, `Comment`, `Keywords`), each language's translation of
//! its message is written as `Key[language]=`, in the order `LINGUAS`
//! names the languages: the message the value is, a list whole, looked up
//! in the language's catalogue, a translation found neither fuzzy nor
//! empty, escaped as `msgfmt` escapes a value (`keyfile::Value`'s
//! writers): a blank that begins it, every line break and backslash.

use atomos_desktop_entry::entry;
use atomos_desktop_entry::keyfile::{Pair, Unwritable};
use atomos_gettext::Catalogue;

atomos_error::error! {
    /// Why a template could not be merged.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) enum Error {
        /// The template is no desktop entry the specification allows.
        #[error("the template is no desktop entry")]
        Template(#[source] entry::Error),
        /// A translation that cannot be written as a value of its key.
        #[error("the {language} translation of {key} cannot be written")]
        Translation {
            /// The language.
            language: String,
            /// The key.
            key: &'static str,
            /// Why.
            #[source]
            source: Unwritable,
        },
    }
}

/// The entry `template` with every translation of `languages` merged in:
/// each language by its code, with its catalogue, in the order given.
///
/// # Errors
///
/// [`Error`] where the template is no desktop entry, or a translation
/// cannot be written as its key's value.
pub(super) fn merged(template: &str, languages: &[(String, Catalogue)]) -> Result<String, Error> {
    let entry = entry::read(template).map_err(Error::Template)?;
    let mut merged = entry.key_file().clone();
    // From the last key to the first, and each key's languages from the
    // last, so that every line is put before its key's line where the
    // template has it, and the languages stand in their order.
    for message in entry.messages().iter().rev() {
        if message.text.is_empty() {
            continue;
        }
        let key = message.key.word();
        for (language, catalogue) in languages.iter().rev() {
            let Some(translation) = translated(catalogue, &message.text) else {
                continue;
            };
            let refused = |source| Error::Translation {
                language: language.clone(),
                key,
                source,
            };
            let value = message.key.value(translation).map_err(refused)?;
            let line = Pair::new(key, Some(language), value).map_err(refused)?;
            merged.insert(message.line, line).map_err(refused)?;
        }
    }
    Ok(merged.to_string())
}

/// The translation of `original` in `catalogue`: an entry without a context
/// whose identifier it is, neither fuzzy nor empty.
fn translated<'a>(catalogue: &'a Catalogue, original: &str) -> Option<&'a str> {
    catalogue
        .entries
        .iter()
        .find(|entry| entry.context.is_none() && entry.identifier == original)
        .filter(|entry| !entry.fuzzy)
        .and_then(|entry| entry.translations.first())
        .map(String::as_str)
        .filter(|translation| !translation.is_empty())
}

#[cfg(test)]
mod tests {
    use atomos_desktop_entry::keyfile::Unwritable;
    use atomos_gettext::{Catalogue, Entry};

    use super::{Error, merged};

    fn catalogue(entries: &[(&str, &str, bool)]) -> Catalogue {
        Catalogue {
            entries: entries
                .iter()
                .map(|&(identifier, translation, fuzzy)| Entry {
                    identifier: identifier.to_owned(),
                    translations: vec![translation.to_owned()],
                    fuzzy,
                    ..Entry::default()
                })
                .collect(),
        }
    }

    /// Verifies: REQ-SEC-19, REQ-SEC-20. Technique: scenario. Oracle: specification.
    #[test]
    fn each_translatable_key_gains_its_languages_before_it_in_their_order() {
        // Technique: equivalence partitioning over the keys a translation
        // gives a value of and a catalogue's entries; oracle: msgfmt
        // --desktop's merge (the oracle test holds every app's to it).
        let template = "# a comment\n[Desktop Entry]\nType=Application\n\nName=Calculator\n\
                        Comment = Count\nKeywords=sum;add\\;more;\nExec=atomos-calculator\n\
                        Icon=Calculator\nActions=new;\n[Desktop Action new]\nName=New\nExec=n\n";
        let german = catalogue(&[
            ("Calculator", " Rechner", false),
            ("Count", "Z\u{e4}hlen", true),
            ("sum;add\\;more;", "Summe;mehr\\;dazu;", false),
            ("Calculator ", "unused", false),
            ("New", "Neu", false),
        ]);
        let french = catalogue(&[("Calculator", "Calculatrice", false), ("Count", "", false)]);
        let languages = [("fr".to_owned(), french), ("de".to_owned(), german)];
        assert_eq!(
            merged(template, &languages).as_deref(),
            Ok(
                "# a comment\n[Desktop Entry]\nType=Application\n\nName[fr]=Calculatrice\n\
                Name[de]=\\sRechner\nName=Calculator\nComment=Count\n\
                Keywords[de]=Summe;mehr\\;dazu;\nKeywords=sum;add\\;more;\n\
                Exec=atomos-calculator\nIcon=Calculator\nActions=new;\n[Desktop Action new]\n\
                Name[de]=Neu\nName=New\nExec=n\n"
            )
        );
    }

    /// Verifies: REQ-SEC-19. Technique: partition. Oracle: specification.
    /// The lines the writer normalises where `msgfmt` copies them.
    #[test]
    fn the_blanks_around_a_line_and_its_end_are_written_as_the_writer_writes_them() {
        assert_eq!(
            merged(
                "[Desktop Entry]  \r\n  # a note\n \t\nType=Application\nName=a\nExec=x",
                &[]
            ),
            Ok("[Desktop Entry]\n# a note\n\nType=Application\nName=a\nExec=x\n".to_owned())
        );
    }

    /// Verifies: REQ-SEC-19. Technique: partition. Oracle: specification.
    #[test]
    fn a_key_line_is_written_trimmed_and_an_empty_message_is_not_translated() {
        assert_eq!(
            merged(
                "[Desktop Entry]\nType=Application\nExec=x\nX-Other = x \nName=\n[X-Group]",
                &[("de".to_owned(), catalogue(&[("", "header", false)]))]
            )
            .as_deref(),
            Ok("[Desktop Entry]\nType=Application\nExec=x\nX-Other=x \nName=\n[X-Group]\n")
        );
    }

    /// Verifies: REQ-SEC-19, REQ-SEC-20. Technique: partition. Oracle: specification.
    #[test]
    fn a_template_or_a_translation_that_does_not_read_back_is_refused() {
        assert!(matches!(
            merged("[Desktop Entry]\nno key here\n", &[]),
            Err(Error::Template(_))
        ));
        let template = "[Desktop Entry]\nType=Application\nName=Calculator\nExec=x\n";
        let bell = catalogue(&[("Calculator", "Rechner\u{7}", false)]);
        assert_eq!(
            merged(template, &[("de".to_owned(), bell)]),
            Err(Error::Translation {
                language: "de".to_owned(),
                key: "Name",
                source: Unwritable::Control('\u{7}')
            })
        );
        let plain = catalogue(&[("Calculator", "Rechner", false)]);
        assert_eq!(
            merged(template, &[("d e".to_owned(), plain)]),
            Err(Error::Translation {
                language: "d e".to_owned(),
                key: "Name",
                source: Unwritable::KeyName("Name[d e]".to_owned())
            })
        );
    }
}
