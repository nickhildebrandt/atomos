// SPDX-License-Identifier: Apache-2.0

//! An app's `po/` directory held to its template: the template it
//! commits, every language's catalogue, the list of messages new in the
//! port that no catalogue need translate, and `LINGUAS`.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use atomos_gettext::{Catalogue, Entry, Message};
use atomos_testkit::golden::{self, Mode};

use super::template::{self, Template};
use super::{Error, named, unreadable};

/// The first line of every file the blessing writes that takes a comment:
/// an app's catalogues are under its licence (CONTRIBUTING §11).
const LICENCE_LINE: &str = "# SPDX-License-Identifier: GPL-3.0-or-later";

/// The list of messages no catalogue need translate.
const UNTRANSLATED: &str = "untranslated.tsv";

/// The list of the languages that ship.
const LINGUAS: &str = "LINGUAS";

/// A language's catalogue, as the file holds it.
#[derive(Debug)]
struct Language {
    /// The language's name, the file's stem (`de`, `sr@latin`).
    name: String,
    /// The bytes of the file.
    written: Vec<u8>,
    /// What it holds.
    catalogue: Catalogue,
}

/// A row of `untranslated.tsv`.
#[derive(Debug, PartialEq, Eq)]
struct Row {
    /// The line it is on, counted from one.
    line: usize,
    /// The message's context, where the column is not empty.
    context: Option<String>,
    /// The message's identifier, unescaped.
    identifier: String,
}

/// An app's `po/` directory, read against the template its sources make.
#[derive(Debug)]
pub struct Catalogues {
    /// The directory.
    directory: PathBuf,
    /// The template the sources make.
    template: Catalogue,
    /// Why the template's file, `<domain>.pot`, does not hold to the
    /// template the sources make, where it does not.
    template_refused: Option<golden::Error>,
    /// Every language's catalogue, in the order of their names.
    languages: Vec<Language>,
    /// The rows of `untranslated.tsv`.
    untranslated: Vec<Row>,
    /// The languages `LINGUAS` names.
    linguas: Vec<String>,
    /// The context and identifier of every message that is a command's
    /// label ([`Template::labels`]).
    commands: Vec<(Option<String>, String)>,
}

impl Catalogues {
    /// The `po/` directory `directory` against `template`: the template's
    /// file `<domain>.pot`, every catalogue `<language>.po` in the order of
    /// their names, `untranslated.tsv` and `LINGUAS`. The template's file is
    /// a golden file, held to the template the sources make by the
    /// workspace's one compare-or-bless ([`golden::compared`]) in the mode
    /// the run was asked for ([`Mode::asked`]).
    ///
    /// A run that blesses (`ATOMOS_BLESS=1`) first writes the template,
    /// merges every catalogue with it as `msgmerge` merges one -- a
    /// translation kept by its context and identifier, a new message added
    /// untranslated, a message no longer in the template dropped, the
    /// header kept, a message whose upstream form ended in an ellipsis the
    /// port dropped given upstream's translation without it, through
    /// `atomos_gettext`'s transform, and a translation of a command's label
    /// kept without one -- and writes each in the canonical form
    /// `atomos_gettext` writes, and writes `LINGUAS`: each through the one
    /// compare-or-bless, which writes a file only where it is not already
    /// those bytes. `untranslated.tsv` is written by hand.
    ///
    /// Every file is read here, once, before any check: a file that cannot
    /// be read fails every test of the app with the same error, and under
    /// blessing nothing is merged until `untranslated.tsv` reads.
    ///
    /// # Errors
    ///
    /// When a file cannot be read or written, a catalogue is none, or a
    /// row of `untranslated.tsv` is malformed.
    pub fn load(directory: &Path, template: &Template) -> Result<Self, Error> {
        Self::load_in(directory, template, Mode::asked())
    }

    /// The `po/` directory `directory` against `template`, as [`Self::load`]
    /// reads it, in `mode` rather than the mode the run was asked for.
    fn load_in(directory: &Path, template: &Template, mode: Mode) -> Result<Self, Error> {
        let wanted = template.catalogue();
        let template_path = directory.join(format!("{}.pot", template.domain()));
        // Blessing, a template that cannot be written fails the load; not
        // blessing, one that does not hold is a finding of its check.
        let template_refused =
            match golden::compared(mode, &template_path, &template.written(), |_| None) {
                Ok(_) => None,
                Err(error) if mode == Mode::Bless => return Err(error.into()),
                Err(error) => Some(error),
            };
        let untranslated = rows(&directory.join(UNTRANSLATED))?;
        let mut languages = Vec::new();
        for path in super::files(directory, "po")? {
            let name = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .ok_or_else(|| Error::Name { path: path.clone() })?
                .to_owned();
            let mut written = std::fs::read(&path).map_err(unreadable(&path))?;
            let mut catalogue =
                atomos_gettext::read(&written).map_err(|source| Error::Catalogue {
                    path: path.clone(),
                    source,
                })?;
            if mode == Mode::Bless {
                catalogue = merged(&wanted, &catalogue, template.commands());
                written = catalogue.po();
                blessed(&path, &written)?;
            }
            languages.push(Language {
                name,
                written,
                catalogue,
            });
        }
        let mut held = Self {
            directory: directory.to_owned(),
            template: wanted,
            template_refused,
            languages,
            untranslated,
            linguas: Vec::new(),
            commands: template.commands().to_vec(),
        };
        let linguas_path = directory.join(LINGUAS);
        if mode == Mode::Bless {
            let mut listed = format!(
                "{LICENCE_LINE}\n{}",
                super::generated_mark(template.domain())
            );
            for language in held.complete() {
                let _ = writeln!(listed, "{language}");
            }
            blessed(&linguas_path, listed.as_bytes())?;
        }
        let listed = std::fs::read_to_string(&linguas_path).map_err(unreadable(&linguas_path))?;
        held.linguas = listed
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(str::to_owned)
            .collect();
        Ok(held)
    }

    /// What keeps the committed template from being the one the sources
    /// make, as the workspace's one compare-or-bless says it
    /// ([`golden::compared`]): its file missing or unreadable, or how it
    /// differs from the template, with the remedy.
    #[must_use]
    pub fn template_differences(&self) -> Vec<String> {
        self.template_refused
            .iter()
            .map(|error| atomos_error::said(error))
            .collect()
    }

    /// What each catalogue holds otherwise than exactly the template's
    /// messages, one difference each.
    #[must_use]
    pub fn catalogue_differences(&self) -> Vec<String> {
        self.languages
            .iter()
            .flat_map(|language| {
                differences(&self.template, &language.catalogue)
                    .into_iter()
                    .map(|difference| {
                        format!(
                            "{}: {difference}; merge it with ATOMOS_BLESS=1",
                            language.name
                        )
                    })
            })
            .collect()
    }

    /// Each catalogue not written in the canonical form `atomos_gettext`
    /// writes: the file is its own golden, and what differs is said as the
    /// golden function says it ([`golden::difference`]).
    #[must_use]
    pub fn uncanonical(&self) -> Vec<String> {
        self.languages
            .iter()
            .filter_map(|language| {
                let canonical = language.catalogue.po();
                (canonical != language.written).then(|| {
                    let path = self.directory.join(format!("{}.po", language.name));
                    format!(
                        "{} is not written as atomos_gettext writes it; {}\n{}",
                        language.name,
                        golden::REMEDY,
                        golden::difference(&path, &language.written, &canonical)
                    )
                })
            })
            .collect()
    }

    /// Each row of `untranslated.tsv` that names no message of the
    /// template, or that names one the template lists no later than the
    /// message of the row above it: the rows follow the template's order,
    /// each once.
    #[must_use]
    pub fn misplaced_rows(&self) -> Vec<String> {
        let mut found = Vec::new();
        let mut previous = None;
        for row in &self.untranslated {
            let name = named(row.context.as_deref(), &row.identifier);
            let position = self.template.entries.iter().position(|entry| {
                entry.context == row.context && entry.identifier == row.identifier
            });
            match position {
                None => found.push(format!(
                    "{UNTRANSLATED} line {}: {name} is no message of the template; remove the row",
                    row.line
                )),
                Some(position) => {
                    if previous.is_some_and(|previous| previous >= position) {
                        found.push(format!(
                            "{UNTRANSLATED} line {}: {name} is listed twice or before a message the row above it names, \
                             which the template lists first; the rows follow the template's order, each once",
                            row.line
                        ));
                    }
                    previous = Some(position);
                }
            }
        }
        found
    }

    /// What keeps `LINGUAS` from naming exactly the languages that
    /// translate every message `untranslated.tsv` does not list, in the
    /// order of their names.
    #[must_use]
    pub fn linguas_differences(&self) -> Vec<String> {
        let complete = self.complete();
        if self.linguas == complete {
            return Vec::new();
        }
        vec![format!(
            "{} names {:?}, where the languages that translate every message {UNTRANSLATED} does not list are {complete:?}; \
             write it with ATOMOS_BLESS=1",
            self.directory.join(LINGUAS).display(),
            self.linguas
        )]
    }

    /// Each language `LINGUAS` names that has no catalogue, or leaves a
    /// message `untranslated.tsv` does not list untranslated or fuzzy: a
    /// language that ships translates every one.
    #[must_use]
    pub fn incomplete_languages(&self) -> Vec<String> {
        let mut found = Vec::new();
        for listed in &self.linguas {
            let Some(language) = self
                .languages
                .iter()
                .find(|language| language.name == *listed)
            else {
                found.push(format!(
                    "{listed}: {LINGUAS} names it, and {listed}.po is missing; \
                     add the catalogue, or write {LINGUAS} with ATOMOS_BLESS=1"
                ));
                continue;
            };
            let missing = self.unlisted_untranslated(&language.catalogue);
            if !missing.is_empty() {
                let names: Vec<String> = missing
                    .iter()
                    .map(|entry| named(entry.context.as_deref(), &entry.identifier))
                    .collect();
                found.push(format!(
                    "{listed} ships, and leaves untranslated or fuzzy: {}; translate them, list one new in \
                     the port in {UNTRANSLATED}, or take the language out with ATOMOS_BLESS=1 and \
                     name it in the commit's Languages-Dropped trailer",
                    names.join(", ")
                ));
            }
        }
        found
    }

    /// Each translation of a command's label that ends in an ellipsis: a
    /// command's label ends in none in any language (the rulebook, R23.6),
    /// whatever upstream's catalogue says. A fuzzy translation is held as
    /// well, as blessing drops the ellipsis from it too.
    #[must_use]
    pub fn ellipsized_commands(&self) -> Vec<String> {
        let mut found = Vec::new();
        for language in &self.languages {
            for entry in &language.catalogue.entries {
                if !template::is_command(
                    &self.commands,
                    entry.context.as_deref(),
                    &entry.identifier,
                ) {
                    continue;
                }
                for translation in entry
                    .translations
                    .iter()
                    .filter(|text| atomos_gettext::ends_in_ellipsis(text))
                {
                    found.push(format!(
                        "{}: the command {} is translated as {translation:?}, which ends in an \
                         ellipsis; drop it, as ATOMOS_BLESS=1 does",
                        language.name,
                        named(entry.context.as_deref(), &entry.identifier),
                    ));
                }
            }
        }
        found
    }

    /// Each translation of one of `messages` -- the messages a program
    /// fills with `atomos_gettext::filled` -- that holds a placeholder the
    /// filler does not read: filled with values, it has as many percent
    /// signs as the filled original, each read, or written as the original
    /// writes one. A fuzzy translation is not used, and not held.
    #[must_use]
    pub fn unfilled_placeholders(&self, messages: &[Message]) -> Vec<String> {
        let values = ["1", "2", "3", "4", "5", "6"];
        let percents = |text: &str| atomos_gettext::filled(text, &values).matches('%').count();
        let mut found = Vec::new();
        for language in &self.languages {
            for entry in &language.catalogue.entries {
                let filled = messages.iter().any(|message| {
                    message.context == entry.context.as_deref()
                        && message.identifier == entry.identifier
                });
                if !filled || entry.fuzzy {
                    continue;
                }
                let expected = percents(&entry.identifier);
                for translation in entry.translations.iter().filter(|text| !text.is_empty()) {
                    if percents(translation) != expected {
                        found.push(format!(
                            "{}: {} is filled as {:?}, a placeholder the program does not fill; \
                             write the translation's placeholders as the original's",
                            language.name,
                            named(entry.context.as_deref(), &entry.identifier),
                            atomos_gettext::filled(translation, &values)
                        ));
                    }
                }
            }
        }
        found
    }

    /// The languages that translate every message `untranslated.tsv` does
    /// not list, in the order of their names.
    fn complete(&self) -> Vec<String> {
        self.languages
            .iter()
            .filter(|language| self.unlisted_untranslated(&language.catalogue).is_empty())
            .map(|language| language.name.clone())
            .collect()
    }

    /// The messages of the template `catalogue` leaves untranslated or
    /// fuzzy that `untranslated.tsv` does not list.
    fn unlisted_untranslated<'a>(&'a self, catalogue: &Catalogue) -> Vec<&'a Entry> {
        catalogue
            .untranslated(&self.template)
            .into_iter()
            .filter(|entry| {
                !self
                    .untranslated
                    .iter()
                    .any(|row| row.context == entry.context && row.identifier == entry.identifier)
            })
            .collect()
    }
}

/// `bytes` blessed as the file `path`, through the workspace's one
/// compare-or-bless: written only where the file is not already them.
fn blessed(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    golden::compared(Mode::Bless, path, bytes, |_| None)?;
    Ok(())
}

/// Whether an entry is a catalogue's header.
fn is_header(entry: &Entry) -> bool {
    entry.identifier.is_empty() && entry.context.is_none()
}

/// Whether two entries are one message: the same context and identifier.
fn same(left: &Entry, right: &Entry) -> bool {
    left.context == right.context && left.identifier == right.identifier
}

/// What a catalogue holds otherwise than the template: messages missing,
/// messages the template does not have, messages out of the template's
/// order, and a message whose plural, notes or number of forms differ.
/// Empty where it holds exactly the template's messages.
fn differences(template: &Catalogue, catalogue: &Catalogue) -> Vec<String> {
    let mut found = Vec::new();
    if !catalogue.entries.first().is_some_and(is_header) {
        found.push(String::from("the first entry is not the header"));
    }
    let wanted: Vec<&Entry> = template
        .entries
        .iter()
        .filter(|entry| !is_header(entry))
        .collect();
    let held: Vec<&Entry> = catalogue
        .entries
        .iter()
        .filter(|entry| !is_header(entry))
        .collect();
    for entry in &wanted {
        if !held.iter().any(|known| same(known, entry)) {
            found.push(format!(
                "missing: {}",
                named(entry.context.as_deref(), &entry.identifier)
            ));
        }
    }
    for entry in &held {
        if !wanted.iter().any(|known| same(known, entry)) {
            found.push(format!(
                "not in the template: {}",
                named(entry.context.as_deref(), &entry.identifier)
            ));
        }
    }
    if !found.is_empty() {
        return found;
    }
    let forms = catalogue.plural_forms();
    for (position, (entry, held)) in wanted.iter().zip(&held).enumerate() {
        let name = named(held.context.as_deref(), &held.identifier);
        if !same(entry, held) {
            found.push(format!(
                "out of the template's order from message {}: {name} where the template has {}",
                position + 1,
                named(entry.context.as_deref(), &entry.identifier)
            ));
            break;
        }
        if entry.plural != held.plural {
            found.push(format!(
                "{name}: the plural is {:?}, the template's {:?}",
                held.plural, entry.plural
            ));
        }
        if entry.notes != held.notes {
            found.push(format!(
                "{name}: the notes are {:?}, the template's {:?}",
                held.notes, entry.notes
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

/// A catalogue merged with the template, as `msgmerge` merges one: its
/// header, then the template's messages in their order with their notes,
/// each with the catalogue's translation of the same context and identifier
/// where it has one, said in a form at least -- marked fuzzy where its
/// plural changed --, else upstream's translation of the message with the
/// ellipsis the port dropped, without it
/// ([`Catalogue::translations_without_ellipsis`]), else the translation of
/// the same words spelled otherwise ([`respelled`]), and untranslated, in
/// as many forms as the language has, where none. A translation of a
/// command's label, one of `commands`, is kept without an ellipsis
/// ([`atomos_gettext::without_ellipsis`]).
fn merged(
    template: &Catalogue,
    catalogue: &Catalogue,
    commands: &[(Option<String>, String)],
) -> Catalogue {
    let forms = catalogue.plural_forms().unwrap_or(2);
    let header = catalogue
        .entries
        .iter()
        .find(|entry| is_header(entry))
        .or_else(|| template.entries.iter().find(|entry| is_header(entry)))
        .cloned()
        .unwrap_or_default();
    let mut entries = vec![header];
    for wanted in template.entries.iter().filter(|entry| !is_header(entry)) {
        let known = catalogue
            .entries
            .iter()
            .find(|entry| same(entry, wanted) && entry.plural.is_some() == wanted.plural.is_some());
        let untranslated = || {
            let count = if wanted.plural.is_some() { forms } else { 1 };
            (vec![String::new(); count], false)
        };
        let derived = || {
            catalogue
                .translations_without_ellipsis(wanted)
                .or_else(|| respelled(catalogue, wanted))
                .map_or_else(untranslated, |translations| (translations, false))
        };
        let (mut translations, fuzzy) = known
            .filter(|entry| entry.translations.iter().any(|form| !form.is_empty()))
            .map_or_else(derived, |entry| {
                (
                    entry.translations.clone(),
                    entry.fuzzy || entry.plural != wanted.plural,
                )
            });
        if template::is_command(commands, wanted.context.as_deref(), &wanted.identifier) {
            for form in &mut translations {
                *form = atomos_gettext::without_ellipsis(form).into_owned();
            }
        }
        entries.push(Entry {
            context: wanted.context.clone(),
            identifier: wanted.identifier.clone(),
            plural: wanted.plural.clone(),
            translations,
            fuzzy,
            notes: wanted.notes.clone(),
        });
    }
    Catalogue { entries }
}

/// The two contexts GNOME's apps give the name of a shortcut, the one of
/// `GtkShortcutsWindow`'s and the one of `AdwShortcutsDialog`'s: a name in
/// the one is the same name in the other.
const SHORTCUT_CONTEXTS: [&str; 2] = ["shortcut window", "shortcuts dialog"];

/// The translations of `wanted` taken from the catalogue's message of the
/// same words spelled otherwise: its identifier and its plural `wanted`'s
/// but for the case of ASCII letters -- the port's title case of a
/// command's name (the rulebook, R23.6) --, the mnemonic's mark `wanted`
/// adds, and the ellipsis a command's label dropped ([`plain`]); in
/// `wanted`'s context, or, for the name of a shortcut, in the other context
/// of a shortcut's name ([`SHORTCUT_CONTEXTS`]) or in none, a button's or a
/// menu's words -- so that the desktop's one name of an act keeps the
/// translations an app had for it. A message with a mnemonic gives none to
/// `wanted` without one, whose translation would show the mark. Each form
/// without an ellipsis; `None` where no complete translation is.
fn respelled(catalogue: &Catalogue, wanted: &Entry) -> Option<Vec<String>> {
    let shortcut =
        |context: Option<&str>| context.is_some_and(|name| SHORTCUT_CONTEXTS.contains(&name));
    let marked = |text: &str| text.contains('_');
    catalogue
        .entries
        .iter()
        .find(|message| {
            !same(message, wanted)
                && (message.context == wanted.context
                    || (shortcut(wanted.context.as_deref())
                        && (message.context.is_none() || shortcut(message.context.as_deref()))))
                && plain(&message.identifier) == plain(&wanted.identifier)
                && message.plural.as_deref().map(plain) == wanted.plural.as_deref().map(plain)
                && (marked(&wanted.identifier) || !marked(&message.identifier))
                && message.translated()
        })
        .map(|message| {
            message
                .translations
                .iter()
                .map(|form| atomos_gettext::without_ellipsis(form).into_owned())
                .collect()
        })
}

/// `text`'s words as [`respelled`] compares them: without an ellipsis at
/// its end and without a mnemonic's mark, in ASCII lower case.
fn plain(text: &str) -> String {
    atomos_gettext::without_ellipsis(text)
        .replace('_', "")
        .to_ascii_lowercase()
}

/// The rows of the list `path`: `context`, `identifier` and why, separated
/// by tabs, a tab, a line feed and a backslash in the first two written
/// `\t`, `\n` and `\\`; a line beginning with `#` a comment.
fn rows(path: &Path) -> Result<Vec<Row>, Error> {
    let text = std::fs::read_to_string(path).map_err(unreadable(path))?;
    let mut rows = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line_number = index + 1;
        let columns: Vec<&str> = line.split('\t').collect();
        let [context, identifier, why] = columns[..] else {
            return Err(Error::Columns {
                path: path.to_owned(),
                line: line_number,
            });
        };
        if why.trim().is_empty() || identifier.is_empty() {
            return Err(Error::Unexplained {
                path: path.to_owned(),
                line: line_number,
            });
        }
        rows.push(Row {
            line: line_number,
            context: if context.is_empty() {
                None
            } else {
                Some(unescaped(context, path, line_number)?)
            },
            identifier: unescaped(identifier, path, line_number)?,
        });
    }
    Ok(rows)
}

/// A column of the list `path`'s line `line` with its escapes undone.
fn unescaped(written: &str, path: &Path, line: usize) -> Result<String, Error> {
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
            other => {
                return Err(Error::Escape {
                    path: path.to_owned(),
                    line,
                    following: other.map_or_else(
                        || String::from("the column's end"),
                        |character| format!("{character:?}"),
                    ),
                });
            }
        }
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::Path;
    use std::time::SystemTime;

    use atomos_desktop_kit::label::Label;
    use atomos_gettext::{Catalogue, Entry, Message};
    use tempfile::TempDir;

    use super::{Catalogues, Mode, golden, merged};
    use crate::translations::{Error, Template};

    const OPEN: Message = Message::new("Open");
    const SAVE: Message = Message::new("Save");
    const FILES: Message = Message {
        context: None,
        identifier: "%d File",
        plural: Some("%d Files"),
    };

    /// The template of the tests: Open, with a note, Save, and a plural.
    fn template() -> Template {
        let mut template = Template::new("atomos-example");
        let made = template
            .messages("the tests", [OPEN, SAVE, FILES], |message| {
                (message == OPEN).then_some("A verb.")
            })
            .map(|_| ());
        assert!(made.is_ok(), "{made:?}");
        template
    }

    /// A language's catalogue: its header with two plural forms, then each
    /// of `entries` -- an identifier, its plural, its translations and
    /// whether it is fuzzy -- with the template's notes.
    fn catalogue(entries: &[(&str, Option<&str>, &[&str], bool)]) -> Vec<u8> {
        let mut catalogue = Catalogue {
            entries: vec![Entry {
                translations: vec![
                    "Content-Type: text/plain; charset=UTF-8\nPlural-Forms: nplurals=2; plural=(n != 1);\n"
                        .to_owned(),
                ],
                ..Entry::default()
            }],
        };
        for (identifier, plural, translations, fuzzy) in entries {
            catalogue.entries.push(Entry {
                context: None,
                identifier: (*identifier).to_owned(),
                plural: plural.map(str::to_owned),
                translations: translations.iter().map(|text| (*text).to_owned()).collect(),
                fuzzy: *fuzzy,
                notes: if *identifier == "Open" {
                    vec!["A verb.".to_owned()]
                } else {
                    Vec::new()
                },
            });
        }
        catalogue.po()
    }

    /// A `po/` directory every check passes: German translates everything,
    /// French all but Save, which the list names, Italian not Open.
    fn directory() -> TempDir {
        let directory =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let files: [(&str, Vec<u8>); 6] = [
            ("atomos-example.pot", template().written()),
            (
                "de.po",
                catalogue(&[
                    ("Open", None, &["\u{d6}ffnen"], false),
                    ("Save", None, &["Speichern"], false),
                    (
                        "%d File",
                        Some("%d Files"),
                        &["%d Datei", "%d Dateien"],
                        false,
                    ),
                ]),
            ),
            (
                "fr.po",
                catalogue(&[
                    ("Open", None, &["Ouvrir"], false),
                    ("Save", None, &[""], false),
                    (
                        "%d File",
                        Some("%d Files"),
                        &["%d fichier", "%d fichiers"],
                        false,
                    ),
                ]),
            ),
            (
                "it.po",
                catalogue(&[
                    ("Open", None, &[""], false),
                    ("Save", None, &["Salva"], false),
                    ("%d File", Some("%d Files"), &["%d File", "%d File"], false),
                ]),
            ),
            (
                "untranslated.tsv",
                b"# context\tidentifier\twhy\n\n\tSave\tnew in the port\n".to_vec(),
            ),
            (
                "LINGUAS",
                b"# SPDX-License-Identifier: GPL-3.0-or-later\nde\n\nfr\n".to_vec(),
            ),
        ];
        for (name, bytes) in files {
            written(directory.path(), name, &bytes);
        }
        directory
    }

    fn written(directory: &Path, name: &str, bytes: &[u8]) {
        let path = directory.join(name);
        std::fs::write(&path, bytes)
            .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)));
    }

    /// The catalogue the file `path` holds.
    fn catalogue_in(path: &Path) -> Catalogue {
        let written = std::fs::read(path)
            .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)));
        atomos_gettext::read(&written)
            .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)))
    }

    /// The modification time of every file of `directory`, in the order of
    /// their names.
    fn times(directory: &Path) -> Vec<(String, SystemTime)> {
        let mut found: Vec<(String, SystemTime)> = std::fs::read_dir(directory)
            .and_then(|entries| {
                entries
                    .map(|entry| -> std::io::Result<(String, SystemTime)> {
                        let entry = entry?;
                        let time = entry.metadata()?.modified()?;
                        Ok((entry.file_name().to_string_lossy().into_owned(), time))
                    })
                    .collect()
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        found.sort();
        found
    }

    fn read(directory: &Path, mode: Mode) -> Catalogues {
        Catalogues::load_in(directory, &template(), mode)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    fn refused(directory: &Path) -> Error {
        match Catalogues::load_in(directory, &template(), Mode::Compare) {
            Ok(read) => panic!("read {read:?}"),
            Err(error) => error,
        }
    }

    /// Every check's findings, in the order a test file asserts them.
    fn findings(catalogues: &Catalogues) -> Vec<String> {
        let mut found = catalogues.template_differences();
        found.extend(catalogues.catalogue_differences());
        found.extend(catalogues.uncanonical());
        found.extend(catalogues.misplaced_rows());
        found.extend(catalogues.linguas_differences());
        found.extend(catalogues.incomplete_languages());
        found.extend(catalogues.ellipsized_commands());
        found
    }

    #[test]
    fn a_directory_that_keeps_every_rule_has_no_finding() {
        let directory = directory();
        assert_eq!(
            findings(&read(directory.path(), Mode::Compare)),
            Vec::<String>::new()
        );
    }

    #[test]
    fn blessing_writes_the_template_merges_every_catalogue_and_lists_the_complete_languages() {
        let directory = directory();
        std::fs::remove_file(directory.path().join("atomos-example.pot"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        written(
            directory.path(),
            "it.po",
            &catalogue(&[
                ("Gone", None, &["Andato"], false),
                ("Open", None, &["Apri"], false),
                ("%d File", None, &["%d File"], false),
            ]),
        );
        written(directory.path(), "LINGUAS", b"it\n");
        let blessed = read(directory.path(), Mode::Bless);
        assert_eq!(findings(&blessed), Vec::<String>::new());
        assert_eq!(
            findings(&read(directory.path(), Mode::Compare)),
            Vec::<String>::new()
        );
        let italian = catalogue_in(&directory.path().join("it.po"));
        let merged: Vec<(&str, &[String], bool)> = italian
            .entries
            .iter()
            .skip(1)
            .map(|entry| {
                (
                    entry.identifier.as_str(),
                    entry.translations.as_slice(),
                    entry.fuzzy,
                )
            })
            .collect();
        assert_eq!(
            merged,
            [
                ("Open", &["Apri".to_owned()][..], false),
                ("Save", &[String::new()][..], false),
                ("%d File", &[String::new(), String::new()][..], false),
            ]
        );
        let listed = std::fs::read_to_string(directory.path().join("LINGUAS"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            listed,
            "# SPDX-License-Identifier: GPL-3.0-or-later\n# @generated by `cargo xtask bless \
             atomos-example translations` from the app's sources and catalogues: bless it again, \
             never edit it\nde\nfr\n"
        );
    }

    /// Verifies: REQ-CI-796. Technique: state transition. Oracle: specification.
    #[test]
    fn a_second_blessing_writes_nothing() {
        // State transition: a directory blessed once is what blessing
        // writes, so blessing it again leaves every file as it is, its
        // time too.
        let directory = directory();
        written(
            directory.path(),
            "it.po",
            &catalogue(&[("Gone", None, &["Andato"], false)]),
        );
        read(directory.path(), Mode::Bless);
        // Every file dated to the epoch: a write would date it now.
        let back = SystemTime::UNIX_EPOCH;
        for (name, _) in times(directory.path()) {
            std::fs::File::options()
                .write(true)
                .open(directory.path().join(name))
                .and_then(|file| file.set_modified(back))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        let before = times(directory.path());
        let blessed = read(directory.path(), Mode::Bless);
        assert_eq!(findings(&blessed), Vec::<String>::new());
        assert_eq!(times(directory.path()), before);
    }

    #[test]
    fn blessing_gives_a_message_the_port_dropped_an_ellipsis_from_upstream_s_translation_without_it()
     {
        // "Save" untranslated beside upstream's "Save…": the port's button
        // lost the ellipsis, its translation is upstream's without one.
        let directory = directory();
        written(
            directory.path(),
            "it.po",
            &catalogue(&[
                ("Save", None, &[""], false),
                ("Save…", None, &["Salva…"], false),
                ("Open", None, &["Apri"], false),
            ]),
        );
        let blessed = read(directory.path(), Mode::Bless);
        assert_eq!(findings(&blessed), Vec::<String>::new());
        let italian = catalogue_in(&directory.path().join("it.po"));
        let save = italian
            .entries
            .iter()
            .find(|entry| entry.identifier == "Save")
            .unwrap_or_else(|| panic!("no Save in {italian:?}"));
        assert_eq!(save.translations, ["Salva"]);
        assert!(!save.fuzzy, "{save:?}");
    }

    #[test]
    fn blessing_takes_the_translation_of_the_same_words_spelled_otherwise() {
        let entry = |context: Option<&str>, identifier: &str, translation: &str| Entry {
            context: context.map(str::to_owned),
            identifier: identifier.to_owned(),
            translations: vec![translation.to_owned()],
            ..Entry::default()
        };
        let header = entry(None, "", "Plural-Forms: nplurals=2; plural=(n != 1);\n");
        let template = Catalogue {
            entries: vec![
                header.clone(),
                entry(Some("shortcut window"), "Find", ""),
                entry(None, "Select All Lines", ""),
                entry(Some("menu"), "Open", ""),
                entry(Some("shortcut window"), "Reset", ""),
                entry(Some("shortcut window"), "Refresh", ""),
                entry(None, "_Restart", ""),
                entry(Some("shortcut window"), "Paste", ""),
                Entry {
                    plural: Some("%d Files".to_owned()),
                    ..entry(None, "%d File", "")
                },
            ],
        };
        let catalogue = Catalogue {
            entries: vec![
                header,
                // A shortcut's name in the other context of shortcuts.
                entry(Some("shortcuts dialog"), "Find", "Suchen"),
                // The port's title case of upstream's words.
                entry(None, "Select all lines", "Alle Zeilen ausw\u{e4}hlen"),
                // Neither another context nor an untranslated message.
                entry(Some("verb"), "Open", "\u{d6}ffnen"),
                entry(Some("shortcuts dialog"), "reset", ""),
                // A shortcut's name in a button's words, without a context.
                entry(None, "Refresh", "Aktualisieren"),
                // A command's label given its mnemonic, upstream's ellipsis
                // dropped from the words and from the translation.
                entry(None, "Restart\u{2026}", "Neustart \u{2026}"),
                // A mnemonic's mark that the name of a shortcut would show.
                entry(None, "_Paste", "_Einf\u{fc}gen"),
                // Nor a message whose plural differs.
                Entry {
                    plural: Some("%d folders".to_owned()),
                    translations: vec!["%d Datei".to_owned(), "%d Dateien".to_owned()],
                    ..entry(None, "%d file", "")
                },
            ],
        };
        let found: Vec<(String, Vec<String>)> = merged(&template, &catalogue, &[])
            .entries
            .into_iter()
            .skip(1)
            .map(|entry| (entry.identifier, entry.translations))
            .collect();
        let forms = |forms: &[&str]| forms.iter().map(|form| (*form).to_owned()).collect();
        assert_eq!(
            found,
            [
                ("Find".to_owned(), forms(&["Suchen"])),
                (
                    "Select All Lines".to_owned(),
                    forms(&["Alle Zeilen ausw\u{e4}hlen"])
                ),
                ("Open".to_owned(), forms(&[""])),
                ("Reset".to_owned(), forms(&[""])),
                ("Refresh".to_owned(), forms(&["Aktualisieren"])),
                ("_Restart".to_owned(), forms(&["Neustart"])),
                ("Paste".to_owned(), forms(&[""])),
                ("%d File".to_owned(), forms(&["", ""])),
            ]
        );
    }

    #[test]
    fn a_command_s_translation_ends_in_no_ellipsis_and_blessing_drops_one() {
        let directory = directory();
        // Open and the files are commands' labels, Quit one the template
        // did not hold yet; Save is no command, and keeps its translation.
        let mut commanded = template();
        let marked = commanded
            .labels(
                "the tests",
                [
                    Label::new("Open"),
                    Label::counted("%d File", "%d Files"),
                    Label::new("_Quit"),
                ],
            )
            .map(|_| ());
        assert!(marked.is_ok(), "{marked:?}");
        let identifiers: Vec<String> = commanded
            .catalogue()
            .entries
            .iter()
            .skip(1)
            .map(|entry| entry.identifier.clone())
            .collect();
        assert_eq!(identifiers, ["Open", "Save", "%d File", "_Quit"]);
        written(
            directory.path(),
            "it.po",
            &catalogue(&[
                ("Open", None, &["Apri \u{2026}"], false),
                ("Save", None, &["Salva..."], true),
                (
                    "%d File",
                    Some("%d Files"),
                    &["%d File\u{2026}", "%d File"],
                    true,
                ),
            ]),
        );
        let load = |mode| {
            Catalogues::load_in(directory.path(), &commanded, mode)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        };
        assert_eq!(
            load(Mode::Compare).ellipsized_commands(),
            [
                "it: the command \"Open\" is translated as \"Apri \u{2026}\", which ends in an ellipsis; drop it, as ATOMOS_BLESS=1 does",
                "it: the command \"%d File\" is translated as \"%d File\u{2026}\", which ends in an ellipsis; drop it, as ATOMOS_BLESS=1 does",
            ]
        );
        assert_eq!(
            load(Mode::Bless).ellipsized_commands(),
            Vec::<String>::new()
        );
        let italian = catalogue_in(&directory.path().join("it.po"));
        let translations: Vec<(&str, &[String])> = italian
            .entries
            .iter()
            .skip(1)
            .map(|entry| (entry.identifier.as_str(), entry.translations.as_slice()))
            .collect();
        assert_eq!(
            translations,
            [
                ("Open", &["Apri".to_owned()][..]),
                ("Save", &["Salva...".to_owned()][..]),
                ("%d File", &["%d File".to_owned(), "%d File".to_owned()][..]),
                ("_Quit", &[String::new()][..]),
            ]
        );
    }

    #[test]
    fn blessing_keeps_a_translation_whose_plural_changed_as_fuzzy() {
        let directory = directory();
        written(
            directory.path(),
            "it.po",
            &catalogue(&[(
                "%d File",
                Some("%d old files"),
                &["%d File", "%d File"],
                false,
            )]),
        );
        let blessed = read(directory.path(), Mode::Bless);
        assert_eq!(findings(&blessed), Vec::<String>::new());
        let italian = std::fs::read(directory.path().join("it.po"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let italian = String::from_utf8_lossy(&italian);
        assert!(
            italian.contains("#, fuzzy\nmsgid \"%d File\"\nmsgid_plural \"%d Files\""),
            "{italian}"
        );
    }

    #[test]
    fn a_template_that_is_missing_differs_or_is_no_catalogue_is_found() {
        let directory = directory();
        let pot = directory.path().join("atomos-example.pot");
        std::fs::remove_file(&pot).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let path = pot.display();
        let missing = read(directory.path(), Mode::Compare).template_differences();
        assert_eq!(
            missing,
            [format!("{path} is not there; {}", golden::REMEDY)]
        );
        let mut smaller = Template::new("atomos-example");
        let made = smaller
            .messages("the tests", [OPEN], |_| Some("A verb."))
            .map(|_| ());
        assert!(made.is_ok(), "{made:?}");
        let committed = smaller.written();
        written(directory.path(), "atomos-example.pot", &committed);
        let differing = read(directory.path(), Mode::Compare).template_differences();
        assert_eq!(
            differing,
            [format!(
                "the output is other than {path}; {}\n{}",
                golden::REMEDY,
                golden::difference(&pot, &committed, &template().written())
            )]
        );
        assert!(
            differing[0].contains("\n+msgid \"Save\"\n"),
            "{differing:?}"
        );
        written(directory.path(), "atomos-example.pot", b"msgid \"open\n");
        let broken = read(directory.path(), Mode::Compare).template_differences();
        assert_eq!(broken.len(), 1);
        assert!(
            broken[0].starts_with(&format!("the output is other than {path}; ")),
            "{broken:?}"
        );
        assert!(broken[0].contains("\n-msgid \"open\n"), "{broken:?}");
    }

    #[test]
    fn a_catalogue_that_is_not_the_template_s_says_each_difference() {
        let directory = directory();
        let cases: [(&[u8], &[&str]); 6] = [
            (
                b"msgid \"Open\"\nmsgstr \"x\"\n",
                &[
                    "the first entry is not the header",
                    "missing: \"Save\"",
                    "missing: \"%d File\"",
                ],
            ),
            (
                &catalogue(&[
                    ("Open", None, &["x"], false),
                    ("Extra", None, &["x"], false),
                ]),
                &[
                    "missing: \"Save\"",
                    "missing: \"%d File\"",
                    "not in the template: \"Extra\"",
                ],
            ),
            (
                &catalogue(&[
                    ("Save", None, &["x"], false),
                    ("Open", None, &["x"], false),
                    ("%d File", Some("%d Files"), &["x", "y"], false),
                ]),
                &[
                    "out of the template's order from message 1: \"Save\" where the template has \"Open\"",
                ],
            ),
            (
                &catalogue(&[
                    ("Open", None, &["x"], false),
                    ("Save", None, &["x"], false),
                    ("%d File", Some("%d Other Files"), &["x", "y"], false),
                ]),
                &[
                    "\"%d File\": the plural is Some(\"%d Other Files\"), the template's Some(\"%d Files\")",
                ],
            ),
            (
                &catalogue(&[
                    ("Open", None, &["x"], false),
                    ("Save", None, &["x"], false),
                    ("%d File", Some("%d Files"), &["x", "y", "z"], false),
                ]),
                &["\"%d File\": 3 forms, where the language has 2"],
            ),
            (
                b"msgid \"\"\nmsgstr \"Content-Type: text/plain; charset=UTF-8\\n\"\n\n\
                  msgid \"Open\"\nmsgstr \"x\"\n\nmsgid \"Save\"\nmsgstr \"x\"\n\n\
                  msgid \"%d File\"\nmsgid_plural \"%d Files\"\nmsgstr[0] \"x\"\nmsgstr[1] \"y\"\n",
                &["\"Open\": the notes are [], the template's [\"A verb.\"]"],
            ),
        ];
        for (written_catalogue, said) in cases {
            written(directory.path(), "it.po", written_catalogue);
            let expected: Vec<String> = said
                .iter()
                .map(|difference| format!("it: {difference}; merge it with ATOMOS_BLESS=1"))
                .collect();
            assert_eq!(
                read(directory.path(), Mode::Compare).catalogue_differences(),
                expected
            );
        }
    }

    #[test]
    fn a_catalogue_not_written_in_the_canonical_form_is_named() {
        let directory = directory();
        let mut german = std::fs::read(directory.path().join("de.po"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        german.extend_from_slice(b"\n\n");
        written(directory.path(), "de.po", &german);
        let found = read(directory.path(), Mode::Compare).uncanonical();
        let [said] = found.as_slice() else {
            panic!("one catalogue is not canonical, found {found:?}");
        };
        assert!(
            said.starts_with(&format!(
                "de is not written as atomos_gettext writes it; {}\n--- ",
                golden::REMEDY
            )),
            "{said}"
        );
        assert!(
            said.contains("\n-\n"),
            "the added empty lines are shown: {said}"
        );
    }

    #[test]
    fn a_row_that_names_no_message_or_is_out_of_the_template_s_order_is_found() {
        let directory = directory();
        written(
            directory.path(),
            "untranslated.tsv",
            b"\tSave\tnew\n\tOpen\tbefore Save\nmenu\tSave\tno such context\n\tSave\tafter Open\n\tSave\ttwice\n\
              \t%d File\tlast\n",
        );
        let misplaced = |line, name| {
            format!(
                "untranslated.tsv line {line}: {name} is listed twice or before a message the row above it names, \
                 which the template lists first; the rows follow the template's order, each once"
            )
        };
        assert_eq!(
            read(directory.path(), Mode::Compare).misplaced_rows(),
            [
                misplaced(2, "\"Open\""),
                "untranslated.tsv line 3: \"Save\" (context \"menu\") is no message of the template; remove the row"
                    .to_owned(),
                misplaced(5, "\"Save\""),
            ]
        );
    }

    #[test]
    fn linguas_that_differs_from_the_complete_languages_and_a_listed_incomplete_language_are_found()
    {
        let directory = directory();
        written(directory.path(), "LINGUAS", b"de\nit\nes\n");
        let catalogues = read(directory.path(), Mode::Compare);
        assert_eq!(
            catalogues.linguas_differences(),
            [format!(
                "{} names [\"de\", \"it\", \"es\"], where the languages that translate every message untranslated.tsv \
                 does not list are [\"de\", \"fr\"]; write it with ATOMOS_BLESS=1",
                directory.path().join("LINGUAS").display()
            )]
        );
        assert_eq!(
            catalogues.incomplete_languages(),
            [
                "it ships, and leaves untranslated or fuzzy: \"Open\"; translate them, list one new in the port \
                 in untranslated.tsv, or take the language out with ATOMOS_BLESS=1 and name it in the commit's \
                 Languages-Dropped trailer",
                "es: LINGUAS names it, and es.po is missing; add the catalogue, or write LINGUAS with ATOMOS_BLESS=1",
            ]
        );
    }

    #[test]
    fn a_translation_with_a_placeholder_the_program_does_not_fill_is_found() {
        let directory = directory();
        written(
            directory.path(),
            "de.po",
            &catalogue(&[
                ("Open", None, &["\u{d6}ffnen %f"], false),
                ("Save", None, &["Speichern %f"], true),
                ("%d File", Some("%d Files"), &["%d Datei", "Dateien"], false),
            ]),
        );
        let catalogues = read(directory.path(), Mode::Compare);
        assert_eq!(
            catalogues.unfilled_placeholders(&[OPEN, SAVE, FILES]),
            [
                "de: \"Open\" is filled as \"\u{d6}ffnen %f\", a placeholder the program does not fill; \
                 write the translation's placeholders as the original's",
            ]
        );
        assert_eq!(
            catalogues.unfilled_placeholders(&[SAVE]),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_malformed_list_of_untranslated_messages_is_refused_at_its_line() {
        let directory = directory();
        for (list, line, expected) in [
            (
                &b"# a comment\n\tSave\n"[..],
                2,
                "a row has three columns, context, identifier and why",
            ),
            (b"\tSave\t \n", 1, "a row names its message and says why"),
            (b"\t\twhy\n", 1, "a row names its message and says why"),
            (
                b"\tSa\\qve\twhy\n",
                1,
                "a backslash before 'q' is no escape of the list, which writes \\t, \\n and \\\\",
            ),
            (
                b"x\\\tSave\twhy\n",
                1,
                "a backslash before the column's end is no escape of the list, which writes \\t, \\n and \\\\",
            ),
        ] {
            written(directory.path(), "untranslated.tsv", list);
            let error = refused(directory.path());
            assert_eq!(
                error.to_string(),
                format!(
                    "{} line {line}: {expected}",
                    directory.path().join("untranslated.tsv").display()
                )
            );
        }
    }

    #[test]
    fn a_list_s_escapes_are_undone() {
        let directory = directory();
        let mut template = Template::new("atomos-example");
        let made = template
            .messages(
                "the tests",
                [Message {
                    context: Some("a\tb"),
                    identifier: "one\ntwo \\ three",
                    plural: None,
                }],
                |_| None,
            )
            .map(|_| ());
        assert!(made.is_ok(), "{made:?}");
        written(
            directory.path(),
            "untranslated.tsv",
            b"a\\tb\tone\\ntwo \\\\ three\twhy\n",
        );
        let catalogues = Catalogues::load_in(directory.path(), &template, Mode::Compare)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(catalogues.misplaced_rows(), Vec::<String>::new());
    }

    #[test]
    fn a_directory_whose_files_cannot_be_read_or_written_is_refused() {
        let directory = directory();
        written(directory.path(), "it.po", b"msgid \"open\n");
        let error = refused(directory.path());
        assert!(
            matches!(&error, Error::Catalogue { path, .. } if path.ends_with("it.po")),
            "{}",
            atomos_error::said(&error)
        );
        written(directory.path(), "it.po", &catalogue(&[]));
        let unnamed = directory.path().join(OsStr::from_bytes(b"\xff.po"));
        std::fs::write(&unnamed, catalogue(&[]))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let error = refused(directory.path());
        assert!(
            matches!(&error, Error::Name { path } if *path == unnamed),
            "{}",
            atomos_error::said(&error)
        );
        std::fs::remove_file(&unnamed)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        std::fs::remove_file(directory.path().join("LINGUAS"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let error = refused(directory.path());
        assert!(
            matches!(&error, Error::Unreadable { path, .. } if path.ends_with("LINGUAS")),
            "{}",
            atomos_error::said(&error)
        );
        // A template whose file is a link to a place in a directory that is
        // not there: none to read, and none to be written through it.
        let pot = directory.path().join("atomos-example.pot");
        std::fs::remove_file(&pot).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        std::os::unix::fs::symlink(directory.path().join("nowhere/atomos-example.pot"), &pot)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let unwritten = Catalogues::load_in(directory.path(), &template(), Mode::Bless).map(|_| ());
        assert!(
            matches!(
                &unwritten,
                Err(Error::Golden(golden::Error::Unwritten { path, .. })) if *path == pot
            ),
            "{unwritten:?}"
        );
        let absent = refused(&directory.path().join("absent"));
        assert!(matches!(absent, Error::Unreadable { .. }), "{absent:?}");
    }

    #[test]
    fn blessing_keeps_a_catalogue_s_header_and_its_fuzzy_marks_and_gives_one_without_the_template_s()
     {
        let directory = directory();
        let header =
            "Content-Type: text/plain; charset=UTF-8\nPlural-Forms: nplurals=2; plural=(n != 1);\n";
        written(
            directory.path(),
            "it.po",
            &catalogue(&[("Open", None, &["Apri"], true)]),
        );
        written(
            directory.path(),
            "pt.po",
            b"msgid \"Save\"\nmsgstr \"Salvar\"\n",
        );
        read(directory.path(), Mode::Bless);
        let italian = catalogue_in(&directory.path().join("it.po"));
        assert_eq!(italian.entries[0].translations, [header]);
        assert!(italian.entries[1].fuzzy, "{:?}", italian.entries[1]);
        assert_eq!(italian.entries[1].translations, ["Apri"]);
        let portuguese = catalogue_in(&directory.path().join("pt.po"));
        assert_eq!(portuguese.entries[0], template().catalogue().entries[0]);
        let forms: Vec<usize> = portuguese
            .entries
            .iter()
            .skip(1)
            .map(|entry| entry.translations.len())
            .collect();
        assert_eq!(
            forms,
            [1, 1, 2],
            "a language that says no number of forms has two"
        );
        assert_eq!(portuguese.entries[2].translations, ["Salvar"]);
    }
}
