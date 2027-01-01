// SPDX-License-Identifier: MIT OR Apache-2.0

//! GNU gettext's message catalogues: a PO file read, held complete against
//! its template and written, and the MO file the C library looks a
//! translation up in, written and read; a program's messages looked up in
//! Rust, in the MO files of its domain mapped in place ([`Domain`],
//! [`mo::Lookup`]); the one reader of a locale's name, and the directories
//! the C library looks its catalogues up in ([`locale`]), the variables
//! that choose a locale ([`locale::BESIDE_LANG`]) and the command line's
//! ([`locale::COMMAND_LINE`]); a catalogue's plural rule read, laid out as
//! a small program, checked for every count up to a million at build and
//! evaluated as the C library does ([`plural`]), and the form it gives a count
//! ([`Catalogue::plural_form`]); the apps' lists of messages not translated
//! yet read ([`pending`]); the desktop's one list of languages, which every
//! program's `po/LINGUAS` names, and the reader of such a list
//! ([`languages`]); the one [`Message`] type the desktop's code names its
//! messages by, the template's source; the one translatable text, a
//! message with its typed, named values ([`text`], [`tr!`]); and the one
//! lookup of a message, [`Translation`], a shared library -- the writer of
//! times, the writer of quantities -- is handed (coretech-r9, R9-1).
//!
//! ## Why it is a crate of its own
//!
//! An app of the atomos Desktop is translated the way every GNOME program
//! is: its messages are looked up by the C library's `dgettext(3)` -- and
//! by GtkBuilder for every translatable string of an interface definition
//! -- in an MO file under `/usr/share/locale/<language>/LC_MESSAGES/`. The
//! translations are written as PO files, and an MO file is made from one by
//! a compiler. GNU's is `msgfmt`, a program, and no build of atomos's may
//! run one (§3); a test that asked it would be an oracle, run in one stage
//! alone (§5d rule 33). So the catalogue is read and the MO file written
//! here, in the binary, byte for byte as `msgfmt` writes it -- which its
//! oracle test holds -- for a test that runs an app in another language and,
//! once the desktop module installs an app, for the build. An MO file is
//! read back here too ([`mo::read`]), the one reader of the format: by the
//! claim that a desktop session's toolkit speaks its person's language
//! (`atomos-testd`'s `translated`, roadmap M12.36), which asks the catalogue
//! the machine carries as the C library would. And a program looks its
//! messages up here, in Rust ([`Domain`]): the format stays
//! GNOME's, the GNU runtime goes (decision 0393; the owner's question F4,
//! settled 2026-12-26). It depends on nothing of this project but the
//! process's own calls, whose one mapping of a file of the verified layer
//! a catalogue is read through (`atomos_syscall_process::mapping`): a file
//! format both sides write, and the build's side and the machine's both
//! read.
//!
//! `polib`, the PO crate of crates.io, was not taken (decision 0105): it
//! reads from a path or a line reader of its own, writes an MO file only to
//! a path and without the hash table the C library looks a message up by,
//! and has a mode that decodes UTF-8 unchecked.
//!
//! ## The formats
//!
//! A PO file is text (the GNU gettext manual, "The Format of PO Files"): an
//! entry is a `msgctxt`, a `msgid`, a `msgid_plural` and one `msgstr` or
//! several `msgstr[n]`, each followed by one or more quoted strings that are
//! joined, with comments before it -- `#,` flags among them, `fuzzy` the one
//! that matters here -- and an obsolete entry, `#~`, kept by the translator
//! and used by nobody. The entry whose `msgid` is empty is the header. Only
//! UTF-8 is read: every catalogue the desktop takes over says so, and a
//! catalogue in another charset is refused rather than misread.
//!
//! An MO file ("The Format of GNU MO Files") is a header of seven 32-bit
//! words, two tables of each string's length and offset -- the originals
//! sorted, a context joined to its message by `EOT` and a plural form by
//! `NUL` -- a hash table, and the strings, each closed by `NUL`.

#![forbid(unsafe_code)]

mod ellipsis;
mod filling;
pub mod languages;
pub mod locale;
mod message;
pub mod mo;
pub mod pending;
pub mod plural;
mod pseudolocale;
mod reading;
pub mod text;
mod translation;
mod writing;

pub use ellipsis::{ends_in_ellipsis, without_ellipsis};
pub use filling::filled;
pub use message::Message;
pub use pseudolocale::Pseudolocale;
pub use reading::{Error, read};
pub use translation::{Domain, English, Translation, Unloaded};

/// The separator GNU gettext puts between a message's context and its
/// identifier in an MO file's key (`EOT`).
const CONTEXT_SEPARATOR: char = '\u{4}';

/// A catalogue: the messages of one PO file, in the order it lists them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Catalogue {
    /// Every entry but the obsolete ones, the header (an empty
    /// `identifier`) among them where the file has one.
    pub entries: Vec<Entry>,
}

/// One entry of a catalogue: a message with its translations.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Entry {
    /// The context that tells two uses of one text apart (`msgctxt`).
    pub context: Option<String>,
    /// The text in the original language, the key it is looked up by
    /// (`msgid`).
    pub identifier: String,
    /// The original's plural form, where the message has one
    /// (`msgid_plural`).
    pub plural: Option<String>,
    /// The translations: one, or one per plural form the language has
    /// (`msgstr`, `msgstr[n]`). An empty one is untranslated.
    pub translations: Vec<String>,
    /// Whether a translator marked the translation unchecked (`#, fuzzy`):
    /// the C library is never handed it.
    pub fuzzy: bool,
    /// What the translator says about the translation, a line each (`# `,
    /// the translator's comments): where it was taken from, and whether a
    /// native speaker has reviewed it. Kept with the translation.
    pub comments: Vec<String>,
    /// What the source says to the translator about the message, a line
    /// each (`#.`, the comments `xgettext` extracts).
    pub notes: Vec<String>,
}

impl Entry {
    /// Whether the message is translated completely: not fuzzy, and every
    /// form it has said. This is what a language that ships is held to;
    /// `msgfmt` is laxer, and so is [`Catalogue::mo`], which writes a
    /// message whose first form is said.
    #[must_use]
    pub fn translated(&self) -> bool {
        !self.fuzzy
            && !self.translations.is_empty()
            && self.translations.iter().all(|form| !form.is_empty())
    }

    /// The key the message is looked up by in an MO file: its context, `EOT`
    /// and its identifier, or the identifier alone.
    #[must_use]
    pub fn key(&self) -> String {
        match &self.context {
            Some(context) => format!("{context}{CONTEXT_SEPARATOR}{}", self.identifier),
            None => self.identifier.clone(),
        }
    }
}

impl Catalogue {
    /// The header's value of `field` (`Plural-Forms`, `Language`), as the
    /// header entry's translation says it, trimmed.
    #[must_use]
    pub fn header(&self, field: &str) -> Option<&str> {
        let header = self
            .entries
            .iter()
            .find(|message| message.identifier.is_empty() && message.context.is_none())?;
        let text = header.translations.first()?;
        text.lines().find_map(|line| {
            let (name, value) = line.split_once(':')?;
            (name.trim() == field).then(|| value.trim())
        })
    }

    /// The header's plural rule (`Plural-Forms`), as the build takes it
    /// ([`plural::Rule::compiled`]): read as the C library reads it, held
    /// to be the one the C library reads in the whole header, and checked
    /// for every count up to [`plural::CHECKED`]; `None` where the header
    /// names no rule.
    #[must_use]
    pub fn plural_rule(&self) -> Option<Result<plural::Rule, plural::Error>> {
        let header = self
            .find(None, "")
            .and_then(|header| header.translations.first())?;
        match plural::Rule::compiled(header) {
            Err(plural::Error::Absent) => None,
            taken => Some(taken),
        }
    }

    /// The message of `context` and `identifier`, as the C library looks
    /// it up by its key: the header is the one with no context and an
    /// empty identifier.
    #[must_use]
    pub fn find(&self, context: Option<&str>, identifier: &str) -> Option<&Entry> {
        self.entries
            .iter()
            .find(|entry| entry.context.as_deref() == context && entry.identifier == identifier)
    }

    /// The number of plural forms the language has, as the header's
    /// `Plural-Forms` says it (`nplurals=N`, [`plural::forms`]), whether or
    /// not its expression reads: what a translation of the language gives,
    /// and what a mended rule keeps.
    #[must_use]
    pub fn plural_forms(&self) -> Option<usize> {
        plural::forms(self.header("Plural-Forms")?).ok()
    }

    /// The form of a plural message the language uses for `count`, as the
    /// header's plural rule ([`Catalogue::plural_rule`]) gives it. A rule
    /// that gives a count up to [`plural::CHECKED`] an index past its
    /// forms, or divides by nought for one, is refused as it is read; past
    /// those counts an index at or past the number of forms is the first
    /// form, as the C library takes it. None where the header has no rule,
    /// or where its rule gives `count` no form -- it divides by nought
    /// there -- and a translation then says the message's English.
    ///
    /// # Errors
    ///
    /// [`plural::Error`], where the header's `Plural-Forms` does not read
    /// or is refused: the C library would take the Germanic rule in its
    /// place, or the first form, which is not the language's, so no form is
    /// taken from it.
    pub fn plural_form(&self, count: u64) -> Result<Option<usize>, plural::Error> {
        let Some(rule) = self.plural_rule() else {
            return Ok(None);
        };
        let rule = rule?;
        Ok(rule
            .form(count)
            .map(|form| if form < rule.forms() { form } else { 0 }))
    }

    /// The messages of `template` -- the catalogue every translation is made
    /// from, its `.pot` -- that this catalogue does not translate: missing,
    /// fuzzy, empty in a form, plural where the template's is not or the
    /// other way round, or a plural one with fewer forms than the language
    /// has. Empty where the catalogue is complete.
    #[must_use]
    pub fn untranslated<'a>(&self, template: &'a Catalogue) -> Vec<&'a Entry> {
        let forms = self.plural_forms();
        template
            .entries
            .iter()
            .filter(|wanted| !wanted.identifier.is_empty())
            .filter(|wanted| {
                let found = self.entries.iter().find(|message| {
                    message.identifier == wanted.identifier && message.context == wanted.context
                });
                match found {
                    Some(message) if message.translated() => {
                        message.plural.is_some() != wanted.plural.is_some()
                            || (wanted.plural.is_some()
                                && forms.is_some_and(|forms| message.translations.len() < forms))
                    }
                    _ => true,
                }
            })
            .collect()
    }

    /// The PO file of the catalogue: each message with its notes, its
    /// fuzzy flag and its fields, a blank line between two, every string
    /// quoted and escaped as GNU gettext reads it, one quoted line per line
    /// of a string that has several -- so that [`read`] gives the catalogue
    /// back.
    #[must_use]
    pub fn po(&self) -> Vec<u8> {
        writing::po(self)
    }

    /// The MO file of the catalogue, as `msgfmt` writes it: the header,
    /// fuzzy or not, and every message that is not fuzzy and whose first
    /// form is said -- a plural one with a later form empty among them --
    /// sorted by key, with the hash table the C library looks a key up by.
    #[must_use]
    pub fn mo(&self) -> Vec<u8> {
        writing::mo(self)
    }
}

#[cfg(test)]
mod tests {
    use super::{Catalogue, Entry, plural};

    fn message(identifier: &str, translations: &[&str]) -> Entry {
        Entry {
            identifier: identifier.to_owned(),
            translations: translations.iter().map(|form| (*form).to_owned()).collect(),
            ..Entry::default()
        }
    }

    fn header(text: &str) -> Entry {
        message("", &[text])
    }

    #[test]
    fn a_message_with_every_form_said_is_translated() {
        assert!(message("File", &["Datei"]).translated());
        assert!(!message("File", &[""]).translated());
        assert!(!message("File", &[]).translated());
        assert!(!message("%d file", &["%d Datei", ""]).translated());
        let fuzzy = Entry {
            fuzzy: true,
            ..message("File", &["Datei"])
        };
        assert!(!fuzzy.translated());
    }

    #[test]
    fn a_context_is_joined_to_its_key_by_end_of_transmission() {
        let plain = message("Open", &["Offen"]);
        assert_eq!(plain.key(), "Open");
        let with_context = Entry {
            context: Some("verb".to_owned()),
            ..plain
        };
        assert_eq!(with_context.key(), "verb\u{4}Open");
    }

    #[test]
    fn the_header_says_its_fields_and_the_plural_forms() {
        let catalogue = Catalogue {
            entries: vec![header(
                "Language: de\nContent-Type: text/plain; charset=UTF-8\nPlural-Forms: nplurals=2; plural=(n != 1);\n",
            )],
        };
        assert_eq!(catalogue.header("Language"), Some("de"));
        assert_eq!(catalogue.header("Last-Translator"), None);
        assert_eq!(catalogue.plural_forms(), Some(2));
        assert_eq!(Catalogue::default().header("Language"), None);
        let unreadable = Catalogue {
            entries: vec![header("Plural-Forms: nplurals=many;\n")],
        };
        assert_eq!(unreadable.plural_forms(), None);
        assert_eq!(unreadable.plural_rule(), Some(Err(plural::Error::Forms)));
        // A rule whose expression does not read keeps its number of forms;
        // the rule itself is refused.
        let mangled = Catalogue {
            entries: vec![header("Plural-Forms: nplurals=3; plural=n%10=1 ? 0 : 1;\n")],
        };
        assert_eq!(mangled.plural_forms(), Some(3));
        assert_eq!(
            mangled.plural_rule(),
            Some(Err(plural::Error::Syntax { at: 4 }))
        );
        assert_eq!(Catalogue::default().plural_rule(), None);
        assert_eq!(
            catalogue
                .plural_rule()
                .map(|rule| rule.map(|rule| rule.forms())),
            Some(Ok(2))
        );
        let unnamed = Catalogue {
            entries: vec![header("Language: de\n")],
        };
        assert_eq!(unnamed.plural_rule(), None);
        // A line before the field that the C library would read instead.
        let noted = Catalogue {
            entries: vec![header(
                "X-Note: nplurals=1; plural=0;\nPlural-Forms: nplurals=2; plural=(n != 1);\n",
            )],
        };
        assert_eq!(
            noted.plural_rule(),
            Some(Err(plural::Error::Elsewhere {
                line: "X-Note: nplurals=1; plural=0;".to_owned()
            }))
        );
        let headerless = Catalogue {
            entries: vec![message("", &[])],
        };
        assert_eq!(headerless.header("Language"), None);
    }

    /// Verifies: R9.5. Technique: equivalence partitioning -- a header
    /// without a rule, with one that reads, one whose index runs past its
    /// forms, one that divides by nought, and one that does not read.
    /// Oracle: the rule's check as it is read ([`plural::Rule::checked`]):
    /// the first count, from nought, given an index past the forms or
    /// divided by nought is named, and no form is taken.
    #[test]
    fn a_count_takes_the_form_the_rule_gives_and_the_first_past_the_last() {
        let with = |rule: &str| Catalogue {
            entries: vec![header(&format!("Plural-Forms: {rule}\n"))],
        };
        assert_eq!(Catalogue::default().plural_form(3), Ok(None));
        let germanic = with("nplurals=2; plural=(n != 1);");
        assert_eq!(germanic.plural_form(1), Ok(Some(0)));
        assert_eq!(germanic.plural_form(3), Ok(Some(1)));
        let past = with("nplurals=2; plural=n;");
        for count in [1, 2, u64::MAX] {
            assert_eq!(
                past.plural_form(count),
                Err(plural::Error::Beyond {
                    count: 2,
                    form: 2,
                    forms: 2
                })
            );
        }
        let divides = with("nplurals=2; plural=1 / (n - 1);");
        assert_eq!(
            divides.plural_form(1),
            Err(plural::Error::Undefined { count: 1 })
        );
        assert_eq!(
            with("nplurals=2; plural=n x;").plural_form(1),
            Err(plural::Error::Syntax { at: 2 })
        );
    }

    #[test]
    fn what_a_catalogue_leaves_untranslated_is_named_against_its_template() {
        let template = Catalogue {
            entries: vec![
                header(""),
                message("File", &[""]),
                message("Edit", &[""]),
                Entry {
                    plural: Some("%d files".to_owned()),
                    ..message("%d file", &["", ""])
                },
                Entry {
                    context: Some("verb".to_owned()),
                    ..message("Open", &[""])
                },
                Entry {
                    plural: Some("%d folders".to_owned()),
                    ..message("%d folder", &["", ""])
                },
            ],
        };
        let catalogue = Catalogue {
            entries: vec![
                header("Plural-Forms: nplurals=3; plural=n%10==1 ? 0 : 1;\n"),
                message("File", &["Datei"]),
                Entry {
                    fuzzy: true,
                    ..message("Edit", &["Bearbeiten"])
                },
                Entry {
                    plural: Some("%d files".to_owned()),
                    ..message("%d file", &["%d Datei", "%d Dateien"])
                },
                message("Open", &["Offen"]),
                message("%d folder", &["%d Ordner"]),
            ],
        };
        let missing: Vec<String> = catalogue
            .untranslated(&template)
            .iter()
            .map(|message| message.key())
            .collect();
        assert_eq!(missing, ["Edit", "%d file", "verb\u{4}Open", "%d folder"]);
        let complete = Catalogue {
            entries: vec![
                header("Plural-Forms: nplurals=2; plural=(n != 1);\n"),
                message("File", &["Datei"]),
                message("Edit", &["Bearbeiten"]),
                Entry {
                    plural: Some("%d files".to_owned()),
                    ..message("%d file", &["%d Datei", "%d Dateien"])
                },
                Entry {
                    context: Some("verb".to_owned()),
                    ..message("Open", &["Offen"])
                },
                Entry {
                    plural: Some("%d folders".to_owned()),
                    ..message("%d folder", &["%d Ordner", "%d Ordner"])
                },
            ],
        };
        assert_eq!(complete.untranslated(&template), Vec::<&Entry>::new());
    }
}
