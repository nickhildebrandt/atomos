// SPDX-License-Identifier: GPL-3.0-or-later

//! The greeter's translations (the rulebook, R9.4 and R9.5): the template
//! `po/atomos-greeter.pot` made from the sources, every language's
//! catalogue `po/<language>.po` holding exactly the template's messages,
//! the messages new in the port listed in `po/untranslated.tsv`, and
//! `po/LINGUAS` naming every language that translates all the others.
//!
//! The template is made from the model's messages,
//! [`atomos_greeter_model::text::messages`], in their order, each with the
//! note [`atomos_greeter_model::text::note`] gives it: the window's
//! interface definitions hold no translatable string, and the program has
//! no desktop entry, metainfo or settings of its own -- it is the login
//! screen, not an app.
//!
//! Every catalogue is a language's translations taken over by context and
//! identifier, a fuzzy one left behind, from gnome-shell 48.7's catalogue
//! and, for the clock's format, gnome-desktop 44.1's (Debian's
//! `gnome-shell.mo` and `gnome-desktop-3.0.mo`, read back with `msgunfmt`
//! as a developer's step), as the shell's are; `untranslated.tsv` lists,
//! one row each, `context`, `identifier` and why, the messages neither
//! has; and a language is complete, and listed in `LINGUAS`, when it
//! translates every message the list does not name. The greeter's labels,
//! [`atomos_greeter::messages::LABELS`], end in no ellipsis in any
//! language, as every command's label (the desktop's rulebook, R23.6):
//! gnome-shell's "Power Off…" and "Restart…" are taken over without it.
//!
//! `ATOMOS_BLESS=1 cargo test -p atomos-greeter --test translations` writes
//! the template, merges every catalogue with it -- a translation kept by
//! its context and identifier, a new message added untranslated, a message
//! no longer in the template dropped, the header kept -- writes each in the
//! canonical form `atomos_gettext` writes, and writes `LINGUAS`. The list
//! of untranslated messages is written by hand: it grows only by messages
//! new in the port (R9.5).

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use atomos_desktop_kit::label::Label;
use atomos_gettext::{Catalogue, Entry, Message, read};
use atomos_greeter::messages;

/// The translation domain, and the name of the template.
const DOMAIN: &str = "atomos-greeter";

/// The header of the template, as `xgettext` writes one without dates.
const TEMPLATE_HEADER: &str = "Project-Id-Version: atomos-greeter\n\
                               MIME-Version: 1.0\n\
                               Content-Type: text/plain; charset=UTF-8\n\
                               Content-Transfer-Encoding: 8bit\n";

/// The first line of every file this test writes that takes a comment.
const LICENCE_LINE: &str = "# SPDX-License-Identifier: GPL-3.0-or-later";

#[test]
fn the_template_is_the_one_the_sources_make() {
    let made = template().po();
    let path = catalogues().join(format!("{DOMAIN}.pot"));
    if blessing() {
        write(&path, &made);
        return;
    }
    let committed = std::fs::read(&path).unwrap_or_else(|error| {
        panic!(
            "{}: {}; write it with ATOMOS_BLESS=1",
            path.display(),
            atomos_error::said(&error)
        )
    });
    if committed == made {
        return;
    }
    let mut said = format!(
        "{} is not the template the sources make; if the change is meant, write it with ATOMOS_BLESS=1",
        path.display()
    );
    match read(&committed) {
        Ok(catalogue) => {
            for difference in differences(template(), &catalogue) {
                let _ = write!(said, "\n  {difference}");
            }
        }
        Err(error) => {
            let _ = write!(
                said,
                "\n  it is no catalogue: {}",
                atomos_error::said(&error)
            );
        }
    }
    panic!("{said}");
}

#[test]
fn every_catalogue_holds_exactly_the_template_s_messages() {
    let mut failures = Vec::new();
    for language in languages() {
        let differences = differences(template(), &language.catalogue);
        if !differences.is_empty() {
            failures.push(format!(
                "{}:\n  {}",
                language.name,
                differences.join("\n  ")
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "these catalogues do not hold the template's messages; merge them with ATOMOS_BLESS=1:\n{}",
        failures.join("\n")
    );
}

#[test]
fn every_catalogue_is_written_in_the_canonical_form() {
    let differing: Vec<&str> = languages()
        .iter()
        .filter(|language| language.catalogue.po() != language.written)
        .map(|language| language.name.as_str())
        .collect();
    assert!(
        differing.is_empty(),
        "these catalogues are not written as atomos_gettext writes them; rewrite them with ATOMOS_BLESS=1: {}",
        differing.join(", ")
    );
}

#[test]
fn the_untranslated_list_names_template_messages_in_their_order() {
    let positions: Vec<usize> = untranslated()
        .iter()
        .map(|row| {
            template()
                .entries
                .iter()
                .position(|message| {
                    message.context == row.context && message.identifier == row.identifier
                })
                .unwrap_or_else(|| {
                    panic!(
                        "po/untranslated.tsv line {}: {} is no message of the template; remove the row",
                        row.line,
                        named(row.context.as_deref(), &row.identifier)
                    )
                })
        })
        .collect();
    for (pair, rows) in positions.windows(2).zip(untranslated().windows(2)) {
        assert!(
            pair[0] < pair[1],
            "po/untranslated.tsv line {}: {} is listed twice or before a message the template lists first; \
             the rows follow the template's order, each once",
            rows[1].line,
            named(rows[1].context.as_deref(), &rows[1].identifier)
        );
    }
}

#[test]
fn linguas_names_every_complete_language() {
    let complete: Vec<&str> = languages()
        .iter()
        .filter(|language| unlisted_untranslated(&language.catalogue).is_empty())
        .map(|language| language.name.as_str())
        .collect();
    let path = catalogues().join("LINGUAS");
    if blessing() {
        let mut written = format!("{LICENCE_LINE}\n");
        for language in &complete {
            let _ = writeln!(written, "{language}");
        }
        write(&path, written.as_bytes());
        return;
    }
    let listed = linguas(&path);
    assert_eq!(
        listed,
        complete,
        "{} does not name exactly the languages that translate every message po/untranslated.tsv does not list; \
         write it with ATOMOS_BLESS=1",
        path.display()
    );
}

#[test]
fn a_listed_language_leaves_nothing_unlisted_untranslated() {
    let path = catalogues().join("LINGUAS");
    if blessing() {
        return;
    }
    let mut failures = Vec::new();
    for listed in linguas(&path) {
        let Some(language) = languages().iter().find(|language| language.name == listed) else {
            failures.push(format!(
                "{listed}: LINGUAS names it, and po/{listed}.po is missing"
            ));
            continue;
        };
        let missing = unlisted_untranslated(&language.catalogue);
        if !missing.is_empty() {
            let names: Vec<String> = missing
                .iter()
                .map(|message| named(message.context.as_deref(), &message.identifier))
                .collect();
            failures.push(format!(
                "{listed} leaves untranslated or fuzzy: {}",
                names.join(", ")
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "a language that ships translates every message po/untranslated.tsv does not list:\n{}",
        failures.join("\n")
    );
}

/// Every label of the greeter's -- a button, a menu's entry, a dialog's
/// response, [`messages::LABELS`] -- is in the template, and translated in
/// no language with an ellipsis at its end, as every command's label (the
/// desktop's rulebook, R23.6).
#[test]
fn a_label_ends_in_no_ellipsis_in_any_language() {
    let same = |entry: &Entry, label: Label| {
        let message = label.message();
        entry.context.as_deref() == message.context && entry.identifier == message.identifier
    };
    let mut found = Vec::new();
    for label in messages::LABELS {
        if !template().entries.iter().any(|entry| same(entry, label)) {
            found.push(format!(
                "the template lacks the label {}",
                named(label.message().context, label.message().identifier)
            ));
        }
        for language in languages() {
            for entry in language
                .catalogue
                .entries
                .iter()
                .filter(|entry| same(entry, label))
            {
                for translation in entry
                    .translations
                    .iter()
                    .filter(|said| !Label::admits(said))
                {
                    found.push(format!(
                        "{}: {} is translated as {translation:?}",
                        language.name,
                        named(label.message().context, label.message().identifier)
                    ));
                }
            }
        }
    }
    assert_eq!(found, Vec::<String>::new());
}

/// Whether the test writes what it would otherwise compare.
fn blessing() -> bool {
    std::env::var_os("ATOMOS_BLESS").is_some_and(|value| value == "1")
}

/// The crate's `po/` directory.
fn catalogues() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("po")
}

/// Writes a blessed file.
fn write(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes)
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)));
}

/// A file of the crate's, as text.
fn text_of(path: &Path) -> String {
    std::fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)))
}

/// A message as a person finds it: its identifier quoted, and its context.
fn named(context: Option<&str>, identifier: &str) -> String {
    match context {
        Some(context) => format!("{identifier:?} (context {context:?})"),
        None => format!("{identifier:?}"),
    }
}

/// Whether a message is a catalogue's header.
fn is_header(message: &Entry) -> bool {
    message.identifier.is_empty() && message.context.is_none()
}

/// What a catalogue holds otherwise than the template: messages missing,
/// messages the template does not have, messages out of the template's
/// order, and a message whose plural, notes or number of forms differ. Empty
/// where it holds exactly the template's messages.
fn differences(template: &Catalogue, catalogue: &Catalogue) -> Vec<String> {
    let mut found = Vec::new();
    if !catalogue.entries.first().is_some_and(is_header) {
        found.push(String::from("the first entry is not the header"));
    }
    let wanted: Vec<&Entry> = template
        .entries
        .iter()
        .filter(|message| !is_header(message))
        .collect();
    let held: Vec<&Entry> = catalogue
        .entries
        .iter()
        .filter(|message| !is_header(message))
        .collect();
    let same = |left: &Entry, right: &Entry| {
        left.context == right.context && left.identifier == right.identifier
    };
    for message in &wanted {
        if !held.iter().any(|known| same(known, message)) {
            found.push(format!(
                "missing: {}",
                named(message.context.as_deref(), &message.identifier)
            ));
        }
    }
    for message in &held {
        if !wanted.iter().any(|known| same(known, message)) {
            found.push(format!(
                "not in the template: {}",
                named(message.context.as_deref(), &message.identifier)
            ));
        }
    }
    if !found.is_empty() {
        return found;
    }
    let forms = catalogue.plural_forms();
    for (position, (message, held)) in wanted.iter().zip(&held).enumerate() {
        let name = named(held.context.as_deref(), &held.identifier);
        if !same(message, held) {
            found.push(format!(
                "out of the template's order from message {}: {name} where the template has {}",
                position + 1,
                named(message.context.as_deref(), &message.identifier)
            ));
            break;
        }
        if message.plural != held.plural {
            found.push(format!(
                "{name}: the plural is {:?}, the template's {:?}",
                held.plural, message.plural
            ));
        }
        if message.notes != held.notes {
            found.push(format!(
                "{name}: the notes are {:?}, the template's {:?}",
                held.notes, message.notes
            ));
        }
        let expected = match (&held.plural, forms) {
            (None, _) => Some(1),
            (Some(_), forms) => forms,
        };
        if let Some(expected) = expected
            && held.translations.len() != expected
        {
            found.push(format!(
                "{name}: {} forms, where the language has {expected}",
                held.translations.len()
            ));
        }
    }
    found
}

/// A language's catalogue, as the file holds it, or under blessing as it
/// is merged with the template and written.
#[derive(Debug)]
struct Language {
    /// The language's name, the file's stem (`de`, `sr@latin`).
    name: String,
    /// The bytes of the file.
    written: Vec<u8>,
    /// What it holds.
    catalogue: Catalogue,
}

/// Every language's catalogue, in the order of their names: read once, and
/// under blessing merged with the template and written once, before any
/// test reads one.
fn languages() -> &'static [Language] {
    static LANGUAGES: OnceLock<Vec<Language>> = OnceLock::new();
    LANGUAGES.get_or_init(|| {
        let directory = catalogues();
        let entries = std::fs::read_dir(&directory).unwrap_or_else(|error| {
            panic!("{}: {}", directory.display(), atomos_error::said(&error))
        });
        let mut paths: Vec<PathBuf> = entries
            .map(|entry| {
                entry
                    .unwrap_or_else(|error| {
                        panic!("{}: {}", directory.display(), atomos_error::said(&error))
                    })
                    .path()
            })
            .filter(|path| path.extension().is_some_and(|extension| extension == "po"))
            .collect();
        paths.sort();
        paths
            .into_iter()
            .map(|path| {
                let name = path
                    .file_stem()
                    .and_then(|stem| stem.to_str())
                    .unwrap_or_else(|| panic!("{}: the name is not UTF-8", path.display()))
                    .to_owned();
                let mut written = std::fs::read(&path).unwrap_or_else(|error| {
                    panic!("{}: {}", path.display(), atomos_error::said(&error))
                });
                let mut catalogue = read(&written).unwrap_or_else(|error| {
                    panic!("{}: {}", path.display(), atomos_error::said(&error))
                });
                if blessing() {
                    catalogue = merged(template(), &catalogue);
                    written = catalogue.po();
                    write(&path, &written);
                }
                Language {
                    name,
                    written,
                    catalogue,
                }
            })
            .collect()
    })
}

/// A catalogue merged with the template, as `msgmerge` merges one: its
/// header, then the template's messages in their order with their notes,
/// each with the catalogue's translation of the same context and identifier
/// where it has one -- marked fuzzy where its plural changed -- and
/// untranslated, in as many forms as the language has, where not.
fn merged(template: &Catalogue, catalogue: &Catalogue) -> Catalogue {
    let forms = catalogue.plural_forms().unwrap_or(2);
    let header = catalogue
        .entries
        .iter()
        .find(|message| is_header(message))
        .or_else(|| template.entries.iter().find(|message| is_header(message)))
        .cloned()
        .unwrap_or_default();
    let mut messages = vec![header];
    for wanted in template
        .entries
        .iter()
        .filter(|message| !is_header(message))
    {
        let known = catalogue.entries.iter().find(|message| {
            message.context == wanted.context
                && message.identifier == wanted.identifier
                && message.plural.is_some() == wanted.plural.is_some()
        });
        let untranslated = || {
            let count = if wanted.plural.is_some() { forms } else { 1 };
            (vec![String::new(); count], false)
        };
        let (translations, fuzzy) = known.map_or_else(untranslated, |message| {
            (
                message.translations.clone(),
                message.fuzzy || message.plural != wanted.plural,
            )
        });
        messages.push(Entry {
            context: wanted.context.clone(),
            identifier: wanted.identifier.clone(),
            plural: wanted.plural.clone(),
            translations,
            fuzzy,
            notes: wanted.notes.clone(),
        });
    }
    Catalogue { entries: messages }
}

/// The messages of the template a catalogue leaves untranslated or fuzzy
/// that `po/untranslated.tsv` does not list.
fn unlisted_untranslated(catalogue: &Catalogue) -> Vec<&'static Entry> {
    catalogue
        .untranslated(template())
        .into_iter()
        .filter(|message| {
            !untranslated()
                .iter()
                .any(|row| row.context == message.context && row.identifier == message.identifier)
        })
        .collect()
}

/// The languages `LINGUAS` names, one a line, a line beginning with `#` a
/// comment.
fn linguas(path: &Path) -> Vec<String> {
    text_of(path)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_owned)
        .collect()
}

/// A row of `po/untranslated.tsv`.
#[derive(Debug)]
struct Row {
    /// The line it is on, counted from one.
    line: usize,
    /// The message's context, where the column is not empty.
    context: Option<String>,
    /// The message's identifier, unescaped.
    identifier: String,
}

/// The rows of `po/untranslated.tsv`: `context`, `identifier` and why,
/// separated by tabs, a tab, a line feed and a backslash in the first two
/// written `\t`, `\n` and `\\`; a line beginning with `#` a comment.
fn untranslated() -> &'static [Row] {
    static ROWS: OnceLock<Vec<Row>> = OnceLock::new();
    ROWS.get_or_init(|| {
        let path = catalogues().join("untranslated.tsv");
        text_of(&path)
            .lines()
            .enumerate()
            .filter(|(_, line)| !line.is_empty() && !line.starts_with('#'))
            .map(|(index, line)| {
                let line_number = index + 1;
                let columns: Vec<&str> = line.split('\t').collect();
                let [context, identifier, why] = columns[..] else {
                    panic!(
                        "{} line {line_number}: a row has three columns, context, identifier and why",
                        path.display()
                    );
                };
                assert!(
                    !why.trim().is_empty() && !identifier.is_empty(),
                    "{} line {line_number}: a row names its message and says why",
                    path.display()
                );
                Row {
                    line: line_number,
                    context: (!context.is_empty()).then(|| unescaped(context, &path, line_number)),
                    identifier: unescaped(identifier, &path, line_number),
                }
            })
            .collect()
    })
}

/// A column of `po/untranslated.tsv` with its escapes undone.
fn unescaped(written: &str, path: &Path, line: usize) -> String {
    let mut text = String::with_capacity(written.len());
    let mut characters = written.chars();
    while let Some(character) = characters.next() {
        if character != '\\' {
            text.push(character);
            continue;
        }
        match characters.next() {
            Some('t') => text.push('\t'),
            Some('n') => text.push('\n'),
            Some('\\') => text.push('\\'),
            other => panic!(
                "{} line {line}: \\{other:?} is no escape of the list",
                path.display()
            ),
        }
    }
    text
}

/// The template, made from the sources once.
fn template() -> &'static Catalogue {
    static TEMPLATE: OnceLock<Catalogue> = OnceLock::new();
    TEMPLATE.get_or_init(|| {
        let mut template = Template::default();
        for message in atomos_greeter_model::text::messages() {
            let mut source = Source::from(&message);
            source
                .notes
                .extend(atomos_greeter_model::text::note(message).map(str::to_owned));
            template.add(&source, "the model's messages");
        }
        assert!(
            template
                .messages
                .iter()
                .all(|message| message.plural.is_none()),
            "a plural message needs the template's Plural-Forms line"
        );
        let mut entries = vec![Entry {
            translations: vec![TEMPLATE_HEADER.to_owned()],
            ..Entry::default()
        }];
        entries.extend(template.messages);
        Catalogue { entries }
    })
}

/// A message the sources say.
#[derive(Debug, Default)]
struct Source {
    /// Its context.
    context: Option<String>,
    /// Its identifier.
    identifier: String,
    /// Its plural.
    plural: Option<String>,
    /// What it says to the translator, a line each.
    notes: Vec<String>,
}

impl From<&Message> for Source {
    fn from(message: &Message) -> Self {
        Self {
            context: message.context.map(str::to_owned),
            identifier: message.identifier.to_owned(),
            plural: message.plural.map(str::to_owned),
            notes: Vec::new(),
        }
    }
}

/// The template's messages, as they are gathered.
#[derive(Debug, Default)]
struct Template {
    /// Each message once, at its first occurrence.
    messages: Vec<Entry>,
}

impl Template {
    /// Adds a message where it first occurs; a later occurrence lends it
    /// its notes where it has none. `origin` names the source for a refusal.
    fn add(&mut self, source: &Source, origin: &str) {
        assert!(
            !source.identifier.is_empty(),
            "{origin}: an empty message is the catalogue's header, and gettext gives the header for it"
        );
        let known = self.messages.iter_mut().find(|message| {
            message.context == source.context && message.identifier == source.identifier
        });
        if let Some(known) = known {
            assert_eq!(
                known.plural,
                source.plural,
                "{origin}: {} is said with two plurals",
                named(source.context.as_deref(), &source.identifier)
            );
            if known.notes.is_empty() {
                known.notes.clone_from(&source.notes);
            }
            return;
        }
        let forms = if source.plural.is_some() { 2 } else { 1 };
        self.messages.push(Entry {
            context: source.context.clone(),
            identifier: source.identifier.clone(),
            plural: source.plural.clone(),
            translations: vec![String::new(); forms],
            fuzzy: false,
            notes: source.notes.clone(),
        });
    }
}
