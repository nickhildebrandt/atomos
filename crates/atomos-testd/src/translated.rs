// SPDX-License-Identifier: Apache-2.0

//! The claim that a desktop session's toolkit speaks its person's language
//! (`translated`, roadmap M12.36): each message of a catalogue looked up as
//! the C library looks it up for the configuration's locale, and its
//! translation held to the one its upstream release gives it.
//!
//! The C library opens `<locale>/LC_MESSAGES/<domain>.mo` under
//! `/usr/share/locale` in each directory of the locale's lookup order
//! ([`atomos_gettext::locale::Locale::lookup_order`]), the most particular first, and a
//! message the first catalogue there does not hold is looked for in the
//! next (`dcigettext.c`'s successors). So it is asked here: the catalogues
//! that are there read by the one MO reader, [`atomos_gettext::mo::read`],
//! and the first that holds the message answers it. Its translation -- the
//! first form -- is held to the claim's SHA-256 of the release's. A
//! catalogue there that does not read fails the claim, naming the file and
//! why: the C library would pass over it in silence, and a person would see
//! English.

use std::path::Path;

use atomos_gettext::{Catalogue, mo};

use crate::answer::Answer;

/// What a context of none is written as on the claims' wire.
const NO_CONTEXT: &str = "-";

/// Where the catalogues are, under the machine's root.
const LOCALE_DIRECTORY: &str = "usr/share/locale";

/// Whether the messages of `domain` are, for `locale`, the translations
/// `release` gives them, on the machine under `root`: `messages` are the
/// wire's fields after the locale, a context or `-`, a message and the
/// SHA-256 of its translation, for each message.
pub(crate) fn answer(
    root: &Path,
    domain: &str,
    release: &str,
    locale: &str,
    messages: &[&str],
) -> Answer {
    if messages.is_empty() || messages.len() % 3 != 0 {
        return Answer::Failed(format!(
            "{domain}: the claim's messages are {} fields, not a context, a message and a \
             digest each",
            messages.len()
        ));
    }
    // A name that is no locale's names no directory: no catalogue is there.
    let order = atomos_gettext::locale::read(locale)
        .map_or_else(|_| Vec::new(), |locale| locale.lookup_order());
    let mut catalogues: Vec<(String, Catalogue)> = Vec::new();
    for language in &order {
        let path = root
            .join(LOCALE_DIRECTORY)
            .join(language)
            .join("LC_MESSAGES")
            .join(format!("{domain}.mo"));
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        let shown = format!("/{LOCALE_DIRECTORY}/{language}/LC_MESSAGES/{domain}.mo");
        match mo::read(&bytes) {
            Ok(catalogue) => catalogues.push((shown, catalogue)),
            Err(error) => {
                return Answer::Failed(format!(
                    "{shown} does not read: {}",
                    atomos_error::said(&error)
                ));
            }
        }
    }
    if catalogues.is_empty() {
        return Answer::Failed(format!(
            "no catalogue of {domain} is there for {locale}: looked in {}",
            order.join(", ")
        ));
    }
    let mut said = Vec::new();
    for &[context, identifier, sha256] in messages.as_chunks::<3>().0 {
        let context = (context != NO_CONTEXT).then_some(context);
        let shown = context.map_or_else(
            || format!("\"{identifier}\""),
            |context| format!("\"{identifier}\" ({context})"),
        );
        let found = catalogues.iter().find_map(|(file, catalogue)| {
            catalogue.find(context, identifier).map(|entry| {
                (
                    file,
                    entry.translations.first().cloned().unwrap_or_default(),
                )
            })
        });
        let Some((file, translation)) = found else {
            return Answer::Failed(format!(
                "{shown} is in no catalogue of {domain} for {locale}: {} said nothing of it",
                catalogues
                    .iter()
                    .map(|(file, _)| file.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        };
        let digest = atomos_hexadecimal::encode(atomos_cryptography::digest::content(
            translation.as_bytes(),
        ));
        if digest != sha256 {
            return Answer::Failed(format!(
                "{file} translates {shown} as \"{translation}\", which is not {release}'s \
                 translation (SHA-256 {sha256}, found {digest})"
            ));
        }
        said.push(format!("{shown} is \"{translation}\" in {file}"));
    }
    Answer::Measured(format!("{release}: {}", said.join("; ")))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_gettext::{Catalogue, Entry};

    use super::answer;
    use crate::answer::Answer;

    /// The SHA-256 of `text`, as the claims name a translation.
    fn digest(text: &str) -> String {
        atomos_hexadecimal::encode(atomos_cryptography::digest::content(text.as_bytes()))
    }

    /// A catalogue of `pairs`, each a context or none, a message and its
    /// translation.
    fn catalogue(pairs: &[(Option<&str>, &str, &str)]) -> Vec<u8> {
        Catalogue {
            entries: pairs
                .iter()
                .map(|(context, identifier, translation)| Entry {
                    context: context.map(str::to_owned),
                    identifier: (*identifier).to_owned(),
                    translations: vec![(*translation).to_owned()],
                    ..Entry::default()
                })
                .collect(),
        }
        .mo()
    }

    /// `bytes` laid under `root` as `language`'s catalogue of `domain`.
    fn laid(root: &Path, language: &str, domain: &str, bytes: &[u8]) {
        let directory = root
            .join("usr/share/locale")
            .join(language)
            .join("LC_MESSAGES");
        std::fs::create_dir_all(&directory)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        std::fs::write(directory.join(format!("{domain}.mo")), bytes)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }

    fn root() -> tempfile::TempDir {
        tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// The wire's fields of the messages Pick a File and Ctrl, each with
    /// its expected translation's digest.
    fn gtk(title: &str, ctrl: &str) -> Vec<String> {
        vec![
            "-".to_owned(),
            "Pick a File".to_owned(),
            digest(title),
            "keyboard label".to_owned(),
            "Ctrl".to_owned(),
            digest(ctrl),
        ]
    }

    fn asked(root: &Path, locale: &str, fields: &[String]) -> Answer {
        let fields: Vec<&str> = fields.iter().map(String::as_str).collect();
        answer(root, "gtk40", "GTK 4.18.6", locale, &fields)
    }

    /// Verifies: R9.5. Technique: decision-table. Oracle: specification.
    #[test]
    fn each_message_is_found_where_the_c_library_finds_it() {
        // a decision table over where the catalogue is
        // (the language's directory, the base language's, both) and what
        // it holds (oracle: gettext's lookup order and its successors).
        let at = root();
        let german = catalogue(&[
            (None, "Pick a File", "Eine Datei w\u{e4}hlen"),
            (Some("keyboard label"), "Ctrl", "Strg"),
        ]);
        laid(at.path(), "de", "gtk40", &german);
        let expected = gtk("Eine Datei w\u{e4}hlen", "Strg");
        // de_DE and de_AT find de's.
        for locale in ["de_DE.UTF-8", "de_AT.UTF-8", "de"] {
            let Answer::Measured(said) = asked(at.path(), locale, &expected) else {
                panic!("{locale}: held");
            };
            assert_eq!(
                said,
                "GTK 4.18.6: \"Pick a File\" is \"Eine Datei w\u{e4}hlen\" in \
                 /usr/share/locale/de/LC_MESSAGES/gtk40.mo; \"Ctrl\" (keyboard label) is \
                 \"Strg\" in /usr/share/locale/de/LC_MESSAGES/gtk40.mo"
            );
        }
        // A catalogue of de_AT's own that holds the title alone: the title
        // is its, the key's name de's, as dcigettext.c walks on.
        laid(
            at.path(),
            "de_AT",
            "gtk40",
            &catalogue(&[(None, "Pick a File", "Datei aussuchen")]),
        );
        let Answer::Measured(said) =
            asked(at.path(), "de_AT.UTF-8", &gtk("Datei aussuchen", "Strg"))
        else {
            panic!("de_AT's own title, de's key");
        };
        assert!(said.contains("in /usr/share/locale/de_AT/LC_MESSAGES/gtk40.mo; \"Ctrl\""));
        assert!(said.ends_with("\"Strg\" in /usr/share/locale/de/LC_MESSAGES/gtk40.mo"));
        // The same messages expected as de's: de_AT's title is not.
        let Answer::Failed(why) = asked(at.path(), "de_AT.UTF-8", &expected) else {
            panic!("de_AT's title is not de's");
        };
        assert!(
            why.starts_with(
                "/usr/share/locale/de_AT/LC_MESSAGES/gtk40.mo translates \"Pick a File\" as \
                 \"Datei aussuchen\", which is not GTK 4.18.6's translation"
            ),
            "{why}"
        );
    }

    /// Verifies: R9.5. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_catalogue_missing_unreadable_or_silent_fails_the_claim() {
        let at = root();
        let expected = gtk("Eine Datei w\u{e4}hlen", "Strg");
        // None there: where it was looked for is said.
        assert_eq!(
            asked(at.path(), "de_DE.UTF-8", &expected),
            Answer::Failed(
                "no catalogue of gtk40 is there for de_DE.UTF-8: looked in de_DE.UTF-8, \
                 de_DE.utf8, de_DE, de.UTF-8, de.utf8, de"
                    .to_owned()
            )
        );
        // The C locale looks nowhere.
        assert!(matches!(
            asked(at.path(), "C", &expected),
            Answer::Failed(_)
        ));
        // One that holds the title and not the key's name.
        laid(
            at.path(),
            "de",
            "gtk40",
            &catalogue(&[(None, "Pick a File", "Eine Datei w\u{e4}hlen")]),
        );
        assert_eq!(
            asked(at.path(), "de_DE.UTF-8", &expected),
            Answer::Failed(
                "\"Ctrl\" (keyboard label) is in no catalogue of gtk40 for de_DE.UTF-8: \
                 /usr/share/locale/de/LC_MESSAGES/gtk40.mo said nothing of it"
                    .to_owned()
            )
        );
        // One that does not read.
        laid(at.path(), "de", "gtk40", b"not an MO file at all");
        let Answer::Failed(why) = asked(at.path(), "de_DE.UTF-8", &expected) else {
            panic!("a file that is no catalogue");
        };
        assert!(
            why.starts_with("/usr/share/locale/de/LC_MESSAGES/gtk40.mo does not read: "),
            "{why}"
        );
        // A claim whose fields are not three a message.
        let Answer::Failed(why) = answer(at.path(), "gtk40", "GTK 4.18.6", "de", &["-", "x"])
        else {
            panic!("two fields");
        };
        assert!(why.contains("2 fields"), "{why}");
        assert!(matches!(
            answer(at.path(), "gtk40", "GTK 4.18.6", "de", &[]),
            Answer::Failed(_)
        ));
    }
}
