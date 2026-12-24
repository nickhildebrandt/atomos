// SPDX-License-Identifier: GPL-3.0-or-later

//! The Console's translations (the rulebook, R9.4 and R9.5): the template
//! `po/atomos-console.pot` made from the sources, every language's
//! catalogue `po/<language>.po` holding exactly the template's messages, the
//! messages new in the port listed in `po/untranslated.tsv`, and
//! `po/LINGUAS` naming every language that translates all the others.
//!
//! The template is made, as `xgettext` would make it, from these sources in
//! this order, a message keeping the place of its first occurrence and the
//! notes of the first occurrence that has any:
//!
//! 1. the interface definitions `data/ui/*.ui`, in the order of their names,
//!    each element marked `translatable="yes"` in document order -- the menus
//!    and objects outside a `template` as well as those in it -- with its
//!    `context` and its `comments`;
//! 2. the kit's, [`atomos_desktop_kit::translation::MESSAGES`], with the
//!    notes [`atomos_desktop_kit::translation::note`] gives them;
//! 3. the program's own, [`atomos_console::messages::all`], with the notes
//!    [`atomos_console::messages::note`] gives them;
//! 4. the desktop entry's `Name`, `Comment` and `Keywords`, in every group --
//!    the `Name` of each `[Desktop Action ...]` too, as `xgettext` extracts
//!    it -- the keywords as one message, the list whole;
//! 5. the metainfo's name, summary, captions, keywords and the paragraphs and
//!    items of its descriptions, its whitespace collapsed as `xgettext`'s
//!    rules for AppStream collapse it, what is marked `translate="no"` left
//!    out;
//! 6. the settings schema's summaries and descriptions, collapsed alike.
//!
//! The model, `atomos_console_model`, says nothing to a person: its two
//! refusals of a command line are upstream's messages, and the program's
//! listing has them.
//!
//! An XML comment just before an element is a note of its message, as
//! `xgettext` takes it, and so is a `comments` attribute of an interface
//! definition's; a comment just before a desktop entry's key is one of the
//! key's.
//!
//! Every catalogue is a language's translations taken over from GNOME
//! Console 51.0's by context and identifier -- a fuzzy one left behind, the
//! translators' e-mail addresses and links taken out of the header and the
//! credits -- the shortcuts dialog's rows "Enlarge Text", "Shrink Text" and
//! "Reset Size" (context `shortcut window`), which upstream's dialog did not
//! have, with the translations of upstream's zoom buttons of the same words
//! (no context); and "Open in Console", the file action the Console's
//! entry declares (decision 0329), with the translations of GNOME Files
//! 52.alpha's own `Open in Consol_e`, its access key's mark left out, as
//! a desktop entry's name has none; `untranslated.tsv` lists, one row
//! each, `context`, `identifier` and why, the messages no catalogue of
//! upstream's has; and a language is complete, and listed in `LINGUAS`, when it translates every
//! message the list does not name.
//!
//! `ATOMOS_BLESS=1 cargo test -p atomos-console --test translations`
//! writes the template, merges every catalogue with it -- a translation kept
//! by its context and identifier, a new message added untranslated, a
//! message no longer in the template dropped, the header kept -- writes each
//! in the canonical form `atomos_gettext` writes, and writes `LINGUAS`. The
//! list of untranslated messages is written by hand: it only shrinks.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use atomos_gettext::{Catalogue, Entry, Message, read};

/// The translation domain, and the name of the template.
const DOMAIN: &str = "atomos-console";

/// The header of the template, as `xgettext` writes one without dates.
const TEMPLATE_HEADER: &str = "Project-Id-Version: atomos-console\n\
                               MIME-Version: 1.0\n\
                               Content-Type: text/plain; charset=UTF-8\n\
                               Content-Transfer-Encoding: 8bit\n";

/// The header line `xgettext` adds to a template that has a plural message.
const TEMPLATE_PLURAL_FORMS: &str = "Plural-Forms: nplurals=INTEGER; plural=EXPRESSION;\n";

/// The first line of every file this test writes that takes a comment.
const LICENCE_LINE: &str = "# SPDX-License-Identifier: GPL-3.0-or-later";

/// The desktop entry keys `xgettext` extracts.
const DESKTOP_KEYS: [&str; 4] = ["Name", "GenericName", "Comment", "Keywords"];

/// The metainfo elements that are a message wherever they are, but under an
/// element marked `translate="no"`.
const METAINFO_ELEMENTS: [&str; 5] = ["name", "summary", "caption", "keyword", "developer_name"];

/// The metainfo elements that are a message inside a `description`.
const METAINFO_DESCRIPTION_ELEMENTS: [&str; 2] = ["p", "li"];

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

#[test]
fn every_translation_of_a_filled_message_leaves_no_placeholder() {
    let filled_messages: Vec<Message> = atomos_desktop_kit::translation::MESSAGES
        .into_iter()
        .chain(atomos_console::messages::all())
        .collect();
    let values = ["1", "2", "3", "4", "5", "6"];
    // A placeholder the filler does not read is left as written: as many
    // percent signs in the filled translation as in the filled original
    // means each was read, or written as the original writes one.
    let percents = |text: &str| atomos_gettext::filled(text, &values).matches('%').count();
    let mut failures = Vec::new();
    for language in languages() {
        for entry in &language.catalogue.entries {
            let filled_message = filled_messages.iter().any(|message| {
                message.context == entry.context.as_deref()
                    && message.identifier == entry.identifier
            });
            if !filled_message || entry.fuzzy {
                continue;
            }
            let expected = percents(&entry.identifier);
            for translation in entry.translations.iter().filter(|text| !text.is_empty()) {
                if percents(translation) != expected {
                    failures.push(format!(
                        "{}: {} is filled as {:?}",
                        language.name,
                        named(entry.context.as_deref(), &entry.identifier),
                        atomos_gettext::filled(translation, &values)
                    ));
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "a translation holds a placeholder the program does not fill:\n{}",
        failures.join("\n")
    );
}

/// Whether the test writes what it would otherwise compare.
fn blessing() -> bool {
    std::env::var_os("ATOMOS_BLESS").is_some_and(|value| value == "1")
}

/// The crate's `po/` directory.
fn catalogues() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("po")
}

/// The crate's `data/` directory.
fn data() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("data")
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
        interface_definitions(&mut template);
        for message in atomos_desktop_kit::translation::MESSAGES {
            let mut source = Source::from(&message);
            source
                .notes
                .extend(atomos_desktop_kit::translation::note(&message).map(str::to_owned));
            template.add(&source, "the kit's messages");
        }
        for message in atomos_console::messages::all() {
            let mut source = Source::from(&message);
            source
                .notes
                .extend(atomos_console::messages::note(message).map(str::to_owned));
            template.add(&source, "the program's messages");
        }
        desktop_entry(&mut template);
        metainfo(&mut template);
        schema(&mut template);
        let mut header = String::from(TEMPLATE_HEADER);
        if template
            .messages
            .iter()
            .any(|message| message.plural.is_some())
        {
            header.push_str(TEMPLATE_PLURAL_FORMS);
        }
        let mut entries = vec![Entry {
            translations: vec![header],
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

/// Lines of a comment, each trimmed, the empty ones left out.
fn note_lines(comment: &str) -> Vec<String> {
    comment
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Text with its runs of XML whitespace collapsed to one space and trimmed,
/// as `xgettext` normalises an ITS rule's text.
fn collapsed(text: &str) -> String {
    text.split([' ', '\t', '\n', '\r'])
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// The interface definitions' messages: every element marked
/// `translatable="yes"`, its text exactly as GtkBuilder hands it to gettext.
fn interface_definitions(template: &mut Template) {
    let directory = data().join("ui");
    let entries = std::fs::read_dir(&directory)
        .unwrap_or_else(|error| panic!("{}: {}", directory.display(), atomos_error::said(&error)));
    let mut paths: Vec<PathBuf> = entries
        .map(|entry| {
            entry
                .unwrap_or_else(|error| {
                    panic!("{}: {}", directory.display(), atomos_error::said(&error))
                })
                .path()
        })
        .filter(|path| path.extension().is_some_and(|extension| extension == "ui"))
        .collect();
    paths.sort();
    for path in paths {
        let origin = path.display().to_string();
        for element in elements(&path) {
            match element.attribute("translatable") {
                None | Some("no") => continue,
                Some("yes") => {}
                Some(other) => panic!(
                    "{origin}: <{}> is translatable={other:?}; write \"yes\" or \"no\", the values xgettext and GtkBuilder both read",
                    element.name
                ),
            }
            assert!(
                !element.nested,
                "{origin}: the translatable <{}> holds an element",
                element.name
            );
            let mut notes = element.notes.clone();
            if let Some(comments) = element.attribute("comments") {
                notes.extend(note_lines(comments));
            }
            let source = Source {
                context: element.attribute("context").map(str::to_owned),
                identifier: element.text.clone(),
                plural: None,
                notes,
            };
            template.add(&source, &origin);
        }
    }
}

/// The desktop entry's messages: each key `xgettext` extracts, its value
/// whole, the comment lines just before it its notes.
fn desktop_entry(template: &mut Template) {
    let path = data().join("de.ts13.atomos.Console.desktop.in");
    let origin = path.display().to_string();
    let mut comments: Vec<String> = Vec::new();
    for line in text_of(&path).lines() {
        let line = line.trim();
        if let Some(comment) = line.strip_prefix('#') {
            comments.extend(note_lines(comment));
            continue;
        }
        let notes = std::mem::take(&mut comments);
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if DESKTOP_KEYS.contains(&key.trim()) {
            let source = Source {
                identifier: value.trim().to_owned(),
                notes,
                ..Source::default()
            };
            template.add(&source, &origin);
        }
    }
}

/// The metainfo's messages, as AppStream's rules for `xgettext` find them.
fn metainfo(template: &mut Template) {
    let path = data().join("de.ts13.atomos.Console.metainfo.xml.in");
    let origin = path.display().to_string();
    for element in elements(&path) {
        let taken = METAINFO_ELEMENTS.contains(&element.name.as_str())
            || (METAINFO_DESCRIPTION_ELEMENTS.contains(&element.name.as_str())
                && element
                    .ancestors
                    .iter()
                    .any(|ancestor| ancestor == "description"));
        if !taken || element.untranslatable {
            continue;
        }
        assert!(
            !element.nested,
            "{origin}: <{}> holds markup, which the template does not take",
            element.name
        );
        let source = Source {
            identifier: collapsed(&element.text),
            notes: element.notes.clone(),
            ..Source::default()
        };
        template.add(&source, &origin);
    }
}

/// The settings schema's messages: each key's summary and description.
fn schema(template: &mut Template) {
    let path = data().join("de.ts13.atomos.Console.gschema.xml");
    let origin = path.display().to_string();
    for element in elements(&path) {
        assert!(
            element.attribute("l10n").is_none(),
            "{origin}: a translated default is a message the template does not take"
        );
        let taken = ["summary", "description"].contains(&element.name.as_str())
            && element
                .ancestors
                .last()
                .is_some_and(|parent| parent == "key");
        if !taken {
            continue;
        }
        let source = Source {
            context: element.attribute("context").map(str::to_owned),
            identifier: collapsed(&element.text),
            plural: None,
            notes: element.notes.clone(),
        };
        template.add(&source, &origin);
    }
}

/// An element of an XML file.
#[derive(Debug, Default)]
struct Element {
    /// Its name.
    name: String,
    /// Its attributes, their values decoded.
    attributes: Vec<(String, String)>,
    /// Its character data, decoded.
    text: String,
    /// Whether it holds another element.
    nested: bool,
    /// The names of the elements around it, the outermost first.
    ancestors: Vec<String>,
    /// Whether it or an element around it is marked `translate="no"`.
    untranslatable: bool,
    /// The lines of the comment just before it.
    notes: Vec<String>,
}

impl Element {
    /// The value of an attribute.
    fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(attribute, _)| attribute == name)
            .map(|(_, value)| value.as_str())
    }
}

/// Every element of an XML file, in the order they begin. A small scanner
/// of the XML these files are written in: elements, attributes, character
/// data and references, comments, CDATA sections, processing instructions
/// and a document type declaration without an internal subset.
fn elements(path: &Path) -> Vec<Element> {
    let origin = path.display().to_string();
    let text = text_of(path);
    let mut found: Vec<Element> = Vec::new();
    let mut open: Vec<usize> = Vec::new();
    let mut comment: Vec<String> = Vec::new();
    let mut rest = text.as_str();
    let after = |rest: &str, end: &str| -> usize {
        rest.find(end)
            .map_or_else(|| panic!("{origin}: {end} is missing"), |at| at + end.len())
    };
    while !rest.is_empty() {
        let Some(at) = rest.find('<') else {
            characters(&mut found, &open, &decoded(rest, &origin));
            break;
        };
        let data = decoded(&rest[..at], &origin);
        if !data.trim().is_empty() {
            comment.clear();
        }
        characters(&mut found, &open, &data);
        rest = &rest[at..];
        if let Some(inner) = rest.strip_prefix("<!--") {
            let end = after(inner, "-->");
            comment = note_lines(&inner[..end - 3]);
            rest = &inner[end..];
        } else if let Some(inner) = rest.strip_prefix("<![CDATA[") {
            let end = after(inner, "]]>");
            characters(&mut found, &open, &inner[..end - 3]);
            rest = &inner[end..];
        } else if rest.starts_with("<?") || rest.starts_with("<!") {
            let end = after(rest, ">");
            rest = &rest[end..];
        } else if let Some(inner) = rest.strip_prefix("</") {
            let end = after(inner, ">");
            let name = inner[..end - 1].trim();
            let index = open
                .pop()
                .unwrap_or_else(|| panic!("{origin}: </{name}> closes nothing"));
            assert_eq!(
                found[index].name, name,
                "{origin}: </{name}> closes <{}>",
                found[index].name
            );
            comment.clear();
            rest = &inner[end..];
        } else {
            let (tag, remainder) = start_tag(&rest[1..], &origin);
            rest = remainder;
            let (written, empty) = match tag.strip_suffix('/') {
                Some(written) => (written, true),
                None => (tag, false),
            };
            let (name, attributes) = attributes(written, &origin);
            if let Some(&parent) = open.last() {
                found[parent].nested = true;
            }
            let ancestors: Vec<String> = open
                .iter()
                .map(|&index| found[index].name.clone())
                .collect();
            let untranslatable = open
                .last()
                .is_some_and(|&parent| found[parent].untranslatable)
                || attributes
                    .iter()
                    .any(|(attribute, value)| attribute == "translate" && value == "no");
            found.push(Element {
                name,
                attributes,
                text: String::new(),
                nested: false,
                ancestors,
                untranslatable,
                notes: std::mem::take(&mut comment),
            });
            if !empty {
                open.push(found.len() - 1);
            }
        }
    }
    assert!(open.is_empty(), "{origin}: an element is not closed");
    found
}

/// Character data added to the innermost open element.
fn characters(found: &mut [Element], open: &[usize], data: &str) {
    if let Some(&index) = open.last() {
        found[index].text.push_str(data);
    }
}

/// A start tag's inside, up to its `>` outside a quoted value, and what
/// follows it.
fn start_tag<'a>(rest: &'a str, origin: &str) -> (&'a str, &'a str) {
    let mut quote = None;
    for (at, character) in rest.char_indices() {
        match (quote, character) {
            (None, '"' | '\'') => quote = Some(character),
            (Some(open), _) if open == character => quote = None,
            (None, '>') => return (rest[..at].trim(), &rest[at + 1..]),
            _ => {}
        }
    }
    panic!("{origin}: a start tag is not closed");
}

/// A start tag's name and attributes, the values normalised as XML
/// normalises an attribute value and decoded.
fn attributes(tag: &str, origin: &str) -> (String, Vec<(String, String)>) {
    let (name, mut rest) = tag.split_once(char::is_whitespace).unwrap_or((tag, ""));
    let mut attributes = Vec::new();
    loop {
        rest = rest.trim_start();
        if rest.is_empty() {
            break;
        }
        let (attribute, value) = rest
            .split_once('=')
            .unwrap_or_else(|| panic!("{origin}: <{name}> has an attribute without a value"));
        let value = value.trim_start();
        let quote = value
            .chars()
            .next()
            .filter(|quote| matches!(quote, '"' | '\''))
            .unwrap_or_else(|| panic!("{origin}: <{name}>'s {attribute} is not quoted"));
        let inner = &value[1..];
        let end = inner
            .find(quote)
            .unwrap_or_else(|| panic!("{origin}: <{name}>'s {attribute} is not closed"));
        let normalised = inner[..end].replace(['\t', '\n', '\r'], " ");
        attributes.push((attribute.trim().to_owned(), decoded(&normalised, origin)));
        rest = &inner[end + 1..];
    }
    (name.to_owned(), attributes)
}

/// Text with its references decoded: the five XML predefines and the
/// numeric character references.
fn decoded(text: &str, origin: &str) -> String {
    let mut decoded = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        decoded.push_str(&rest[..at]);
        rest = &rest[at + 1..];
        let end = rest
            .find(';')
            .unwrap_or_else(|| panic!("{origin}: a reference is not closed by ;"));
        let reference = &rest[..end];
        let character = match reference {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => reference
                .strip_prefix("#x")
                .map(|digits| u32::from_str_radix(digits, 16))
                .or_else(|| reference.strip_prefix('#').map(str::parse))
                .and_then(Result::ok)
                .and_then(char::from_u32),
        };
        decoded.push(character.unwrap_or_else(|| {
            panic!("{origin}: &{reference}; is no reference this scanner knows")
        }));
        rest = &rest[end + 1..];
    }
    decoded.push_str(rest);
    decoded
}
