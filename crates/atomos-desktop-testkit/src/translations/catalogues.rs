// SPDX-License-Identifier: Apache-2.0

//! An app's `po/` directory held to its template: the template it
//! commits, every language's catalogue, the list of messages new in the
//! port that no catalogue need translate, and `LINGUAS`.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use atomos_gettext::pending::{self, Row};
use atomos_gettext::{Catalogue, Entry, Message, plural};
use atomos_testkit::golden::{self, Mode};

use super::template::{self, Menu, Template};
use super::{Error, named, unreadable};

/// The first line of every file the blessing writes that takes a comment:
/// an app's catalogues are under its licence (CONTRIBUTING §11).
const LICENCE_LINE: &str = "# SPDX-License-Identifier: GPL-3.0-or-later";

/// The list of messages no catalogue need translate.
const UNTRANSLATED: &str = "untranslated.tsv";

/// The list of the languages that ship.
const LINGUAS: &str = "LINGUAS";

/// CLDR 48's cardinal plural rules, the file
/// `common/supplemental/plurals.xml` as the Unicode Consortium releases it
/// (`data/cldr/plurals.xml`; `ATTRIBUTION.md`).
const CLDR_PLURALS: &str = include_str!("../../data/cldr/plurals.xml");

/// The integer samples of the languages a shipped catalogue counts in and
/// CLDR 48 has no rule for, each with its category: atomos's, not CLDR's.
/// Occitan counts as GNOME's Occitan team counts in 55 of the 56 catalogues
/// of GNOME's main branches read on 2026-12-25, `nplurals=2; plural=(n >
/// 1)`: 0 and 1 in the first form.
const OWN_SAMPLES: [(&str, &str, &str); 2] = [
    ("oc", "one", "0~1"),
    ("oc", "other", "2~17, 100, 1000, 10000, 100000"),
];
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
    /// The menus of the template's interface definitions.
    menus: Vec<Menu>,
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
                catalogue = merged(&wanted, &catalogue, template.commands(), &name);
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
            menus: template.menus(),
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

    /// Each translation of a message the program fills with
    /// `atomos_gettext::filled` -- one of `program`, its own, or of the
    /// kit's, [`atomos_desktop_kit::translation::MESSAGES`], which the kit
    /// fills wherever it shows them -- that holds a placeholder the filler
    /// does not read: filled with values, it has as many percent signs as
    /// the filled original, each read, or written as the original writes
    /// one -- or as the language's own script writes one, the Arabic
    /// percent sign U+066A, as GNOME's Persian, Arabic and Uyghur
    /// catalogues do. A fuzzy translation is not used, and not held.
    #[must_use]
    pub fn unfilled_placeholders(&self, program: &[Message]) -> Vec<String> {
        let values = ["1", "2", "3", "4", "5", "6"];
        let percents = |text: &str| {
            atomos_gettext::filled(text, &values)
                .matches(['%', '\u{66a}'])
                .count()
        };
        let mut found = Vec::new();
        for language in &self.languages {
            for entry in &language.catalogue.entries {
                let mut messages = program
                    .iter()
                    .chain(&atomos_desktop_kit::translation::MESSAGES);
                let filled = messages.any(|message| {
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

    /// Every finding of the checks every app's catalogues are held to, in
    /// this order: the template ([`Self::template_differences`]), the
    /// catalogues' messages ([`Self::catalogue_differences`]) and form
    /// ([`Self::uncanonical`]), the untranslated list
    /// ([`Self::misplaced_rows`]), `LINGUAS` ([`Self::linguas_differences`],
    /// [`Self::incomplete_languages`]), the plural rules
    /// ([`Self::plural_rule_findings`]) and the access keys
    /// ([`Self::access_key_findings`]). An app's test asserts it empty.
    #[must_use]
    pub fn findings(&self) -> Vec<String> {
        [
            self.template_differences(),
            self.catalogue_differences(),
            self.uncanonical(),
            self.misplaced_rows(),
            self.linguas_differences(),
            self.incomplete_languages(),
            self.plural_rule_findings(),
            self.access_key_findings(),
            self.ellipsized_commands(),
        ]
        .concat()
    }

    /// Each language `LINGUAS` names whose plural rule, where the template
    /// has a plural message, is not one the C library reads as written
    /// (else it takes the Germanic rule, two forms and `n != 1`), whose
    /// plural translations do not each give as many forms as the rule
    /// has, or that CLDR's integer samples for the language
    /// (`data/cldr/plurals.xml`) contradict: a sample the rule gives
    /// no form of the catalogue, a form no sample reaches, or -- where the
    /// rule has a form for each of CLDR's categories -- a form that holds
    /// samples of two, a number said in another's words; where it has
    /// fewer, the team's choice, 1 in the form of a sample CLDR says as
    /// `other`. A rule finer than CLDR's, a category in more than one form,
    /// is no contradiction: each form is said rightly.
    #[must_use]
    pub fn plural_rule_findings(&self) -> Vec<String> {
        if !self
            .template
            .entries
            .iter()
            .any(|entry| entry.plural.is_some())
        {
            return Vec::new();
        }
        let mut found = Vec::new();
        for language in self
            .languages
            .iter()
            .filter(|language| self.linguas.contains(&language.name))
        {
            let name = &language.name;
            let rule = match language.catalogue.plural_rule() {
                None => {
                    found.push(format!(
                        "{name}: the header has no Plural-Forms, and the C library takes the Germanic rule; write the language's rule"
                    ));
                    continue;
                }
                Some(Err(error)) => {
                    found.push(format!(
                        "{name}: the Plural-Forms {:?} does not read ({}), and the C library takes the Germanic rule; write the language's rule",
                        language.catalogue.header("Plural-Forms").unwrap_or_default(),
                        atomos_error::said(&error)
                    ));
                    continue;
                }
                Some(Ok(rule)) => rule,
            };
            for entry in language
                .catalogue
                .entries
                .iter()
                .filter(|entry| entry.plural.is_some())
            {
                if entry.translated() && entry.translations.len() != rule.forms() {
                    found.push(format!(
                        "{name}: {} gives {} forms, and the rule has {}",
                        named(entry.context.as_deref(), &entry.identifier),
                        entry.translations.len(),
                        rule.forms()
                    ));
                }
            }
            let Some(samples) = cldr_samples(name) else {
                found.push(format!(
                    "{name}: CLDR's plural rules have no samples for the language; give it samples of atomos's own (OWN_SAMPLES)"
                ));
                continue;
            };
            found.extend(disagreements(name, &rule, &samples));
        }
        found
    }

    /// Each item of a menu ([`Template::menus`]) whose label, in English --
    /// the template's identifiers -- or in a language `LINGUAS` names, has
    /// an access key -- the character after the first `_` that is not
    /// doubled, in either case, as GTK matches it -- in English and none, or
    /// more than one, translated. In a menu GTK builds ([`Menu::gtk`]) an
    /// item of the program's has no access key in any language: GTK's
    /// catalogues give GTK's own items theirs, and no catalogue of the
    /// app's can keep clear of them. A message left untranslated is shown
    /// in English. Two items of a menu with one key are no finding but a
    /// note ([`Self::access_key_notes`]).
    #[must_use]
    pub fn access_key_findings(&self) -> Vec<String> {
        self.access_keys_said().0
    }

    /// Each two items of a menu that, in English or in a language
    /// `LINGUAS` names, have one access key: GTK goes round between them at
    /// each press of the key, so the menu works, and an app's test prints
    /// them for the translator rather than fails.
    #[must_use]
    pub fn access_key_notes(&self) -> Vec<String> {
        self.access_keys_said().1
    }

    /// What [`Self::access_key_findings`] and [`Self::access_key_notes`]
    /// say, in that order.
    fn access_keys_said(&self) -> (Vec<String>, Vec<String>) {
        let mut found = Vec::new();
        let mut notes = Vec::new();
        let english = std::iter::once(("en", None));
        let languages = self
            .languages
            .iter()
            .filter(|language| self.linguas.contains(&language.name))
            .map(|language| (language.name.as_str(), Some(&language.catalogue)));
        for (name, catalogue) in english.chain(languages) {
            for menu in &self.menus {
                let (menu_found, menu_notes) = menu_findings(name, catalogue, menu);
                found.extend(menu_found);
                notes.extend(menu_notes);
            }
        }
        (found, notes)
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

/// What [`Catalogues::access_key_findings`] finds in `menu` in the
/// language `name`, its labels as `catalogue` translates them, or as the
/// template says them where it is none, and what
/// [`Catalogues::access_key_notes`] notes there.
fn menu_findings(
    name: &str,
    catalogue: Option<&Catalogue>,
    menu: &Menu,
) -> (Vec<String>, Vec<String>) {
    let mut found = Vec::new();
    let mut notes = Vec::new();
    let mut keys: Vec<(String, String)> = Vec::new();
    for (context, identifier) in &menu.labels {
        let shown = catalogue
            .and_then(|catalogue| {
                catalogue.entries.iter().find(|entry| {
                    entry.context == *context
                        && entry.identifier == *identifier
                        && entry.translated()
                })
            })
            .and_then(|entry| entry.translations.first())
            .unwrap_or(identifier);
        let shown_keys = access_keys(shown);
        if menu.gtk {
            if !shown_keys.is_empty() {
                found.push(format!(
                    "{name}: {}: {shown:?} has an access key in a menu GTK builds, whose own items GTK's catalogues give theirs; give it none",
                    menu.name
                ));
            }
            continue;
        }
        if access_keys(identifier).is_empty() {
            continue;
        }
        match &shown_keys[..] {
            [key] => {
                if let Some((other, _)) = keys.iter().find(|(_, known)| known == key) {
                    notes.push(format!(
                        "{name}: {}: {shown:?} and {other:?} have one access key, {key:?}, which GTK goes round between",
                        menu.name
                    ));
                }
                keys.push((shown.clone(), key.clone()));
            }
            _ => found.push(format!(
                "{name}: {}: {shown:?} has not exactly one access key, as {identifier:?} has",
                menu.name
            )),
        }
    }
    (found, notes)
}

/// The access keys of a label as GTK reads them: the character after
/// each `_` that is not doubled -- a doubled one is an underscore shown --
/// lowered, as GTK matches a key in either case.
fn access_keys(label: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let mut characters = label.chars();
    while let Some(character) = characters.next() {
        if character != '_' {
            continue;
        }
        match characters.next() {
            Some('_') | None => {}
            Some(key) => keys.push(key.to_lowercase().collect()),
        }
    }
    keys
}

/// Where CLDR's integer samples for the language `name` contradict `rule`
/// ([`Catalogues::plural_rule_findings`]), each said.
fn disagreements(name: &str, rule: &plural::Rule, samples: &[(String, u64)]) -> Vec<String> {
    let mut found = Vec::new();
    let mut reached = vec![false; rule.forms()];
    for (category, number) in samples {
        match rule.form(*number) {
            Some(form) if form < rule.forms() => reached[form] = true,
            _ => found.push(format!(
                "{name}: the rule gives {number} (CLDR's {category}) no form of its {}",
                rule.forms()
            )),
        }
    }
    for (form, _) in reached.iter().enumerate().filter(|(_, reached)| !**reached) {
        found.push(format!(
            "{name}: no number of CLDR's samples takes form {form}"
        ));
    }
    // Where the rule has a form for each category CLDR gives integer
    // samples of, no form holds samples of two: one would be said in
    // another's words, as Russian's 12 in the words of 2 by a rule
    // without its teens. A rule finer than CLDR's -- a team's form
    // for 1 alone -- splits a category, which says each rightly. A
    // rule of fewer forms merges by the team's choice -- Turkish's one
    // form, French's `many` of the millions in `other` -- and is held
    // only to keep 1 apart from what CLDR says as `other`.
    let mut categories: Vec<&str> = samples
        .iter()
        .map(|(category, _)| category.as_str())
        .collect();
    categories.sort_unstable();
    categories.dedup();
    if rule.forms() >= categories.len() {
        let mut first: Vec<(Option<usize>, u64, &str, bool)> = Vec::new();
        for (category, number) in samples {
            let form = rule.form(*number);
            match first.iter_mut().find(|(known, _, _, _)| *known == form) {
                Some((_, earlier, its, said)) if *its != category.as_str() && !*said => {
                    *said = true;
                    found.push(format!(
                        "{name}: the rule gives {earlier} (CLDR's {its}) and {number} (CLDR's {category}) one form"
                    ));
                }
                Some(_) => {}
                None => first.push((form, *number, category.as_str(), false)),
            }
        }
    } else if rule.forms() > 1
        && !samples
            .iter()
            .any(|(category, number)| *number == 1 && category == "other")
    {
        for (_, number) in samples.iter().filter(|(category, _)| *category == "other") {
            if rule.form(*number) == rule.form(1) {
                found.push(format!(
                    "{name}: the rule gives {number}, which CLDR says as `other`, the form of 1"
                ));
            }
        }
    }
    found
}

/// CLDR's integer samples for the gettext language `language`, each with
/// its category, or none where CLDR has no rule for it and atomos gives it
/// none of its own ([`OWN_SAMPLES`]). The language is CLDR's locale
/// without the script or variant gettext writes after `@`; with its region
/// where CLDR has a rule of the region's own (`pt_PT`), its language alone
/// otherwise -- and gettext's `pt`, Portugal's Portuguese, is CLDR's
/// `pt_PT`, as CLDR's `pt` is Brazil's.
fn cldr_samples(language: &str) -> Option<Vec<(String, u64)>> {
    let base = language.split('@').next().unwrap_or(language);
    let locale = if base == "pt" { "pt_PT" } else { base };
    [locale, locale.split('_').next().unwrap_or(locale)]
        .into_iter()
        .find_map(|wanted| {
            CLDR_PLURALS
                .split("<pluralRules ")
                .skip(1)
                .find(|rules| {
                    attribute(rules, "locales")
                        .is_some_and(|locales| locales.split_whitespace().any(|one| one == wanted))
                })
                .map(rules_samples)
        })
        .or_else(|| {
            let own: Vec<(String, u64)> = OWN_SAMPLES
                .iter()
                .filter(|(language, _, _)| {
                    [locale, locale.split('_').next().unwrap_or(locale)].contains(language)
                })
                .flat_map(|(_, category, integers)| samples(category, integers))
                .collect();
            (!own.is_empty()).then_some(own)
        })
}

/// The integer samples of a `pluralRules` element of CLDR's, from its
/// attributes on: each `pluralRule`'s category and the integers after its
/// `@integer`, up to its `@decimal`.
fn rules_samples(rules: &str) -> Vec<(String, u64)> {
    let rules = rules.split("</pluralRules>").next().unwrap_or(rules);
    rules
        .split("<pluralRule ")
        .skip(1)
        .flat_map(|rule| {
            let category = attribute(rule, "count").unwrap_or_default();
            let body = rule.split_once('>').map_or("", |(_, body)| body);
            let body = body.split("</pluralRule>").next().unwrap_or(body);
            let integers = body
                .split_once("@integer")
                .map_or("", |(_, integers)| integers);
            samples(
                category,
                integers.split("@decimal").next().unwrap_or(integers),
            )
        })
        .collect()
}

/// The value of the attribute `name` at the start of `element`, the text
/// after an element's name.
fn attribute<'a>(element: &'a str, name: &str) -> Option<&'a str> {
    let tag = element.split('>').next().unwrap_or(element);
    let (_, value) = tag.split_once(&format!("{name}=\""))?;
    value.split_once('"').map(|(value, _)| value)
}

/// The samples CLDR's notation writes in `integers` for `category`: a list
/// separated by commas of integers and ranges `a~b`, every integer from
/// `a` to `b`; the compact notation (`1c6`) and the ellipsis say no integer
/// a rule of gettext's counts, and are left out.
fn samples(category: &str, integers: &str) -> Vec<(String, u64)> {
    integers
        .split(',')
        .map(str::trim)
        .filter_map(|item| {
            let (first, last) = item.split_once('~').unwrap_or((item, item));
            Some(first.parse::<u64>().ok()?..=last.parse::<u64>().ok()?)
        })
        .flatten()
        .map(|number| (category.to_owned(), number))
        .collect()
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
/// the same words spelled otherwise in the language `language`
/// ([`respelled`]), and untranslated, in as many forms as the language has,
/// where none. A catalogue without a header takes the template's, its
/// comments -- the template's mark -- left out. A translation of a
/// command's label, one of `commands`, is kept without an ellipsis
/// ([`atomos_gettext::without_ellipsis`]).
fn merged(
    template: &Catalogue,
    catalogue: &Catalogue,
    commands: &[(Option<String>, String)],
    language: &str,
) -> Catalogue {
    let forms = catalogue.plural_forms().unwrap_or(2);
    // A catalogue without a header takes the template's, without the
    // template's comments: its mark says the template is generated, which a
    // catalogue is not.
    let header = catalogue
        .entries
        .iter()
        .find(|entry| is_header(entry))
        .cloned()
        .or_else(|| {
            template
                .entries
                .iter()
                .find(|entry| is_header(entry))
                .map(|header| Entry {
                    comments: Vec::new(),
                    ..header.clone()
                })
        })
        .unwrap_or_default();
    let mut entries = vec![header];
    for wanted in template.entries.iter().filter(|entry| !is_header(entry)) {
        let known = catalogue
            .entries
            .iter()
            .find(|entry| same(entry, wanted) && entry.plural.is_some() == wanted.plural.is_some());
        let untranslated = || {
            let count = if wanted.plural.is_some() { forms } else { 1 };
            (vec![String::new(); count], false, Vec::new())
        };
        let derived = || {
            catalogue
                .translations_without_ellipsis(wanted)
                .or_else(|| respelled(catalogue, wanted, language))
                .map_or_else(untranslated, |translations| {
                    (translations, false, Vec::new())
                })
        };
        let (mut translations, fuzzy, comments) = known
            .filter(|entry| entry.translations.iter().any(|form| !form.is_empty()))
            .map_or_else(derived, |entry| {
                (
                    entry.translations.clone(),
                    entry.fuzzy || entry.plural != wanted.plural,
                    entry.comments.clone(),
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
            comments,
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
/// translations an app had for it. A message whose access key is marked as
/// `wanted`'s is taken before one that differs. A translation is never
/// taken as it is where its mark and `wanted`'s differ: one without a mark
/// for `wanted` with one is given one, and one with a mark for `wanted`
/// without one loses it ([`keyed`], in `language`). Each form without an
/// ellipsis; `None` where no complete translation is.
fn respelled(catalogue: &Catalogue, wanted: &Entry, language: &str) -> Option<Vec<String>> {
    let shortcut =
        |context: Option<&str>| context.is_some_and(|name| SHORTCUT_CONTEXTS.contains(&name));
    let marked = |text: &str| !access_keys(text).is_empty();
    let spelled: Vec<&Entry> = catalogue
        .entries
        .iter()
        .filter(|message| {
            !same(message, wanted)
                && (message.context == wanted.context
                    || (shortcut(wanted.context.as_deref())
                        && (message.context.is_none() || shortcut(message.context.as_deref()))))
                && plain(&message.identifier) == plain(&wanted.identifier)
                && message.plural.as_deref().map(plain) == wanted.plural.as_deref().map(plain)
                && message.translated()
        })
        .collect();
    spelled
        .iter()
        .find(|message| marked(&message.identifier) == marked(&wanted.identifier))
        .or_else(|| spelled.first())
        .map(|message| {
            message
                .translations
                .iter()
                .map(|form| {
                    keyed(
                        &wanted.identifier,
                        &atomos_gettext::without_ellipsis(form),
                        language,
                        &[],
                    )
                })
                .collect()
        })
}

/// The languages whose script puts no letter of theirs on a key, as
/// GNOME's own catalogues of them write an access key: the source's letter
/// in brackets after the label, `(_V)`.
const BRACKETED: [&str; 5] = ["ja", "ko", "zh_CN", "zh_HK", "zh_TW"];

/// `translation`, a translation of `source` in `language`, with an access
/// key exactly where `source` has one -- a pure function of its four
/// arguments. Where `source` has none, a mark of `translation`'s goes
/// (a doubled `__`, an underscore shown, stays). Where `source` has one and
/// `translation` none, the mark goes before: `source`'s own key letter in
/// `translation`, case ignored, at the start of a word first; else the
/// first letter of a word, then any letter, that is not the key of a
/// sibling, one of `taken` (lower case, as [`access_keys`] says them --
/// empty where the menu is not known); else any letter. In a language of
/// [`BRACKETED`], and where `translation` has no letter, the key is
/// `source`'s letter in brackets after the text, before an ellipsis or a
/// colon that ends it. A translation with a key of its own is kept as it is.
fn keyed(source: &str, translation: &str, language: &str, taken: &[String]) -> String {
    let Some(key) = access_keys(source).into_iter().next() else {
        return unmarked(translation);
    };
    if !access_keys(translation).is_empty() {
        return translation.to_owned();
    }
    let letters: Vec<(usize, char, bool)> = translation
        .char_indices()
        .scan(None, |previous: &mut Option<char>, (at, character)| {
            let starts = !previous.is_some_and(char::is_alphanumeric);
            *previous = Some(character);
            Some((at, character, starts))
        })
        .filter(|(_, character, _)| character.is_alphabetic())
        .collect();
    let lower = |character: char| character.to_lowercase().collect::<String>();
    let free = |character: char| !taken.contains(&lower(character));
    let own = |character: char| lower(character) == key;
    let placed = (!BRACKETED.contains(&language))
        .then(|| {
            letters
                .iter()
                .find(|(_, character, starts)| *starts && own(*character))
                .or_else(|| letters.iter().find(|(_, character, _)| own(*character)))
                .or_else(|| {
                    letters
                        .iter()
                        .find(|(_, character, starts)| *starts && free(*character))
                })
                .or_else(|| letters.iter().find(|(_, character, _)| free(*character)))
                .or_else(|| letters.first())
        })
        .flatten();
    if let Some((at, _, _)) = placed {
        return format!("{}_{}", &translation[..*at], &translation[*at..]);
    }
    let end = ["\u{2026}", "...", ":", "\u{ff1a}"]
        .iter()
        .find_map(|tail| translation.strip_suffix(tail).map(|text| (text, *tail)));
    let (text, tail) = end.unwrap_or((translation, ""));
    format!("{text}(_{}){tail}", key.to_uppercase())
}

/// `text` without the marks of its access keys: each `_` that is not
/// doubled goes, a doubled one stays as it is.
fn unmarked(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut characters = text.chars().peekable();
    while let Some(character) = characters.next() {
        if character != '_' {
            out.push(character);
        } else if characters.peek() == Some(&'_') {
            out.push_str("__");
            characters.next();
        }
    }
    out
}

/// `text`'s words as [`respelled`] compares them: without an ellipsis at
/// its end and without a mnemonic's mark, in ASCII lower case.
fn plain(text: &str) -> String {
    atomos_gettext::without_ellipsis(text)
        .replace('_', "")
        .to_ascii_lowercase()
}

/// The rows of the list `path` ([`pending::rows`]).
fn rows(path: &Path) -> Result<Vec<Row>, Error> {
    let text = std::fs::read_to_string(path).map_err(unreadable(path))?;
    pending::rows(&text).map_err(|error| {
        let path = path.to_owned();
        match error {
            pending::Error::Columns { line } => Error::Columns { path, line },
            pending::Error::Unexplained { line } => Error::Unexplained { path, line },
            pending::Error::Escape { line, following } => Error::Escape {
                path,
                line,
                following,
            },
        }
    })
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
                comments: Vec::new(),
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
                // French says 0 as it says 1 (CLDR's `one`: 0 and 1).
                String::from_utf8_lossy(&catalogue(&[
                    ("Open", None, &["Ouvrir"], false),
                    ("Save", None, &[""], false),
                    (
                        "%d File",
                        Some("%d Files"),
                        &["%d fichier", "%d fichiers"],
                        false,
                    ),
                ]))
                .replace("plural=(n != 1);", "plural=(n > 1);")
                .into_bytes(),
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

    /// Every check's findings, as an app's test asserts them.
    fn findings(catalogues: &Catalogues) -> Vec<String> {
        catalogues.findings()
    }

    /// The German catalogue of the tests' template whose header says the
    /// plural rule `rule`, its plural message given `forms`.
    fn german(rule: Option<&str>, forms: &[&str]) -> Vec<u8> {
        let written = catalogue(&[
            ("Open", None, &["\u{d6}ffnen"], false),
            ("Save", None, &["Speichern"], false),
            ("%d file", Some("%d files"), forms, false),
        ]);
        let field = rule.map_or_else(String::new, |rule| format!("\"Plural-Forms: {rule}\\n\"\n"));
        String::from_utf8_lossy(&written)
            .replace(
                "\"Plural-Forms: nplurals=2; plural=(n != 1);\\n\"\n",
                &field,
            )
            .into_bytes()
    }

    /// Verifies: R9.5. Technique: equivalence partitioning -- a rule that
    /// agrees, one that merges two categories in a form, one with a form no
    /// sample reaches, one that does not read, one finer than CLDR's.
    /// Oracle: CLDR 48's samples (data/cldr/plurals.xml).
    #[test]
    fn a_shipped_catalogue_s_plural_rule_reads_and_cldr_s_samples_agree_with_it() {
        // Oracle: CLDR 48's samples for German (one: 1; other: 0, 2-16,
        // 100, ...) against gettext's evaluation of each rule. Partition:
        // the language's rule; none; one that does not read; one that puts
        // 1 with `other`; one with a form no sample reaches; translations
        // with fewer forms than the rule; one that merges two categories;
        // one that splits a category, finer than CLDR.
        let directory = directory();
        let place = directory.path();
        let found = |rule: Option<&str>, forms: &[&str]| {
            written(place, "de.po", &german(rule, forms));
            read(place, Mode::Compare).plural_rule_findings()
        };
        assert_eq!(
            found(
                Some("nplurals=2; plural=(n != 1);"),
                &["%d Datei", "%d Dateien"]
            ),
            Vec::<String>::new()
        );
        assert_eq!(
            found(None, &["%d Datei", "%d Dateien"]),
            [
                "de: the header has no Plural-Forms, and the C library takes the Germanic rule; write the language's rule"
            ]
        );
        assert_eq!(
            found(
                Some("nplurals=2; plural=n%10=1;"),
                &["%d Datei", "%d Dateien"]
            ),
            [
                "de: the Plural-Forms \"nplurals=2; plural=n%10=1;\" does not read (the plural rule's expression does not read at byte 4), and the C library takes the Germanic rule; write the language's rule"
            ]
        );
        assert_eq!(
            found(
                Some("nplurals=2; plural=n > 1;"),
                &["%d Datei", "%d Dateien"]
            ),
            ["de: the rule gives 1 (CLDR's one) and 0 (CLDR's other) one form"]
        );
        assert_eq!(
            found(
                Some("nplurals=3; plural=n != 1;"),
                &["%d Datei", "%d Dateien", "%d Dateien"]
            ),
            ["de: no number of CLDR's samples takes form 2"]
        );
        assert_eq!(
            found(
                Some("nplurals=3; plural=n == 1 ? 0 : n == 2 ? 1 : 2;"),
                &["%d Datei", "%d Dateien"]
            ),
            ["de: \"%d file\" gives 2 forms, and the rule has 3"]
        );
        // A sample the rule gives no form of the catalogue's.
        assert_eq!(
            found(
                Some("nplurals=2; plural=n == 3 ? 2 : n != 1;"),
                &["%d Datei", "%d Dateien"]
            ),
            ["de: the rule gives 3 (CLDR's other) no form of its 2"]
        );
    }

    /// Verifies: R9.5. Technique: equivalence partitioning -- a language
    /// with more CLDR categories than the rule's forms, a language CLDR has
    /// no rule for, a rule merging two categories it has forms for, and a
    /// rule finer than CLDR's. Oracle: CLDR 48's samples
    /// (data/cldr/plurals.xml).
    #[test]
    fn a_rule_is_held_to_its_own_language_s_categories() {
        let directory = directory();
        let place = directory.path();
        // French has three categories, the rule two by the team's choice:
        // held only to keep 1 apart from `other`, which this rule breaks.
        written(place, "LINGUAS", b"fr\n");
        written(
            place,
            "fr.po",
            &german(Some("nplurals=2; plural=n > 2;"), &["%d", "%d"]),
        );
        assert_eq!(
            read(place, Mode::Compare).plural_rule_findings(),
            ["fr: the rule gives 2, which CLDR says as `other`, the form of 1"]
        );
        // Turkish has two categories, the rule one form by the team's
        // choice: nothing to keep apart.
        written(place, "LINGUAS", b"tr\n");
        written(
            place,
            "tr.po",
            &german(Some("nplurals=1; plural=0;"), &["%d"]),
        );
        assert_eq!(
            read(place, Mode::Compare).plural_rule_findings(),
            Vec::<String>::new()
        );
        // A shipped language CLDR has no rule for is named.
        written(place, "LINGUAS", b"qaa\n");
        written(
            place,
            "qaa.po",
            &german(Some("nplurals=2; plural=(n != 1);"), &["%d", "%d"]),
        );
        assert_eq!(
            read(place, Mode::Compare).plural_rule_findings(),
            [
                "qaa: CLDR's plural rules have no samples for the language; give it samples of atomos's own (OWN_SAMPLES)"
            ]
        );
        // Russian's rule without its teens: 12 in the form of 2, which CLDR
        // says as `few`, where CLDR says it as `many`. And Serbian's, which
        // gives 1 a form of its own beside 21's: finer than CLDR, no finding.
        written(place, "LINGUAS", b"ru\n");
        written(
            place,
            "ru.po",
            &german(
                Some("nplurals=3; plural=n%10==1 && n%100!=11 ? 0 : n%10>=2 && n%10<=4 ? 1 : 2;"),
                &["%d", "%d", "%d"],
            ),
        );
        assert_eq!(
            read(place, Mode::Compare).plural_rule_findings(),
            ["ru: the rule gives 2 (CLDR's few) and 12 (CLDR's many) one form"]
        );
        written(
            place,
            "ru.po",
            &german(
                Some(
                    "nplurals=3; plural=(n%10==1 && n%100!=11 ? 0 : n%10>=2 && n%10<=4 && (n%100<10 || n%100>=20) ? 1 : 2);",
                ),
                &["%d", "%d", "%d"],
            ),
        );
        assert_eq!(
            read(place, Mode::Compare).plural_rule_findings(),
            Vec::<String>::new()
        );
        written(
            place,
            "ru.po",
            &german(
                Some(
                    "nplurals=4; plural=n==1 ? 3 : n%10==1 && n%100!=11 ? 0 : n%10>=2 && n%10<=4 && (n%100<10 || n%100>=20) ? 1 : 2;",
                ),
                &["%d", "%d", "%d", "%d"],
            ),
        );
        assert_eq!(
            read(place, Mode::Compare).plural_rule_findings(),
            Vec::<String>::new()
        );
    }

    /// Verifies: R9.5. Technique: error guessing -- a language without CLDR
    /// data. Oracle: the samples table, which has no row for it.
    #[test]
    fn a_language_cldr_has_no_rule_for_is_named() {
        // The samples are found by gettext's language: without its script
        // or variant, with its region where CLDR has a rule of the region's.
        assert!(super::cldr_samples("sr@latin").is_some_and(|samples| !samples.is_empty()));
        assert!(
            super::cldr_samples("pt_BR")
                .is_some_and(|samples| samples.contains(&("one".to_owned(), 0)))
        );
        assert!(
            super::cldr_samples("pt")
                .is_some_and(|samples| !samples.contains(&("one".to_owned(), 0)))
        );
        assert_eq!(super::cldr_samples("qaa"), None);
    }

    /// Verifies: R9.5. Technique: example-based testing of CLDR's notation
    /// -- a range, a list, the compact notation, the ellipsis, the decimal
    /// samples, a rule without integers -- and of the languages atomos
    /// counts itself. Oracle: CLDR 48's `plurals.xml`, its rules for French
    /// and Russian read by hand; Occitan's samples as GNOME's team counts.
    #[test]
    fn cldr_s_samples_are_read_as_its_notation_writes_them() {
        let french = "locales=\"fr\">\
             <pluralRule count=\"one\">i = 0,1 @integer 0, 1 @decimal 0.0~1.5</pluralRule>\
             <pluralRule count=\"many\">e = 0 @integer 1000000, 1c6, \u{2026} @decimal 1.1c6</pluralRule>\
             <pluralRule count=\"other\"> @integer 2~4, 100, 1c3, \u{2026} @decimal 2.0~3.5</pluralRule>\
             <pluralRule count=\"zero\"> @decimal 0.0</pluralRule>\
             </pluralRules><pluralRules locales=\"xx\">\
             <pluralRule count=\"one\"> @integer 7</pluralRule>";
        let said = |category: &str, number: u64| (category.to_owned(), number);
        assert_eq!(
            super::rules_samples(french),
            [
                said("one", 0),
                said("one", 1),
                said("many", 1_000_000),
                said("other", 2),
                said("other", 3),
                said("other", 4),
                said("other", 100),
            ]
        );
        assert_eq!(super::attribute(french, "locales"), Some("fr"));
        assert_eq!(super::attribute(french, "count"), None);
        // The shipped file: Russian's teens are CLDR's `many`, 21 its `one`.
        let russian = super::cldr_samples("ru").unwrap_or_default();
        assert!(russian.contains(&said("many", 12)) && russian.contains(&said("one", 21)));
        assert!(!russian.iter().any(|(category, _)| category == "other"));
        // Occitan, which CLDR has no rule for, is counted as atomos counts it.
        let occitan = super::cldr_samples("oc").unwrap_or_default();
        assert_eq!(occitan.first(), Some(&said("one", 0)));
        assert!(occitan.contains(&said("one", 1)) && occitan.contains(&said("other", 2)));
        assert_eq!(occitan.len(), 2 + 16 + 4);
        // A region of a language atomos counts is counted as the language.
        assert_eq!(super::cldr_samples("oc_FR"), Some(occitan));
    }

    /// Verifies: R9.5. Technique: equivalence partitioning -- a shared key in
    /// either case, a missing key, a doubled underscore. Oracle: GTK's reading
    /// of a mnemonic (the character after a single underscore, matched in
    /// either case).
    #[test]
    fn every_access_key_of_a_menu_is_its_own_in_every_shipped_language() {
        // Partition: keys apart; two items with one key in either case; a
        // translation without a key; a message left untranslated, shown in
        // English; a doubled underscore, which is no key; a language that
        // does not ship.
        let sources =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        written(
            sources.path(),
            "window.ui",
            b"<interface><menu id=\"menu\"><section>\
              <item><attribute name=\"label\" translatable=\"yes\">_Open</attribute></item>\
              <item><attribute name=\"label\" translatable=\"yes\">_Save</attribute></item>\
              <item><attribute name=\"label\" translatable=\"yes\">Sh_are</attribute></item>\
              <item><attribute name=\"label\" translatable=\"yes\">A__B</attribute></item>\
              </section></menu></interface>",
        );
        let mut template = Template::new("atomos-example");
        let made = template.interface_definitions(sources.path()).map(|_| ());
        assert!(made.is_ok(), "{made:?}");
        let directory =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let language = |entries: &[(&str, &str)]| {
            let mut catalogue = Catalogue {
                entries: vec![Entry {
                    translations: vec!["Content-Type: text/plain; charset=UTF-8\n".to_owned()],
                    ..Entry::default()
                }],
            };
            for (identifier, translation) in entries {
                catalogue.entries.push(Entry {
                    identifier: (*identifier).to_owned(),
                    translations: vec![(*translation).to_owned()],
                    ..Entry::default()
                });
            }
            catalogue.po()
        };
        written(
            directory.path(),
            "atomos-example.pot",
            &template.catalogue().po(),
        );
        written(directory.path(), "untranslated.tsv", b"# none\n");
        written(directory.path(), "LINGUAS", b"de\nfr\n");
        written(
            directory.path(),
            "de.po",
            &language(&[
                ("_Open", "\u{d6}_ffnen"),
                ("_Save", "_Speichern"),
                ("Sh_are", "Tei_len"),
                ("A__B", "A__B"),
            ]),
        );
        written(
            directory.path(),
            "fr.po",
            &language(&[
                ("_Open", "_Ouvrir"),
                ("_Save", "Enregistrer"),
                ("Sh_are", "_ouvrir"),
                ("A__B", ""),
            ]),
        );
        written(
            directory.path(),
            "it.po",
            &language(&[
                ("_Open", "_Apri"),
                ("_Save", "S_alva"),
                ("Sh_are", "_Condividi"),
                ("A__B", "A__B"),
            ]),
        );
        let read = Catalogues::load_in(directory.path(), &template, Mode::Compare)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let menu = format!(
            "{}: the menu menu",
            sources.path().join("window.ui").display()
        );
        assert_eq!(
            read.access_key_findings(),
            [format!(
                "fr: {menu}: \"Enregistrer\" has not exactly one access key, as \"_Save\" has"
            )]
        );
        assert_eq!(
            read.access_key_notes(),
            [format!(
                "fr: {menu}: \"_ouvrir\" and \"_Ouvrir\" have one access key, \"o\", which GTK goes round between"
            )]
        );
    }

    /// Verifies: R9.5. Technique: equivalence partitioning -- a key shared
    /// in English by an item added in code, an item of a menu GTK builds
    /// with a key in English or only translated, one without. Oracle: the
    /// rulebook's R9.5 -- GTK's catalogues give GTK's own items their keys,
    /// so the program's take none there -- and GTK's reading of a mnemonic.
    #[test]
    fn items_added_in_code_are_held_in_english_and_none_in_a_menu_gtk_builds_has_a_key() {
        let sources =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        written(
            sources.path(),
            "window.ui",
            b"<interface><menu id=\"menu\"><section>\
              <item><attribute name=\"label\" translatable=\"yes\">_Open</attribute></item>\
              </section></menu>\
              <property name=\"label\" translatable=\"yes\">_Other</property>\
              <property name=\"label\" translatable=\"yes\">Tr_im</property>\
              <property name=\"label\" translatable=\"yes\">Trim</property>\
              <property name=\"label\" translatable=\"yes\">Wrap</property>\
              </interface>",
        );
        let mut template = Template::new("atomos-example");
        let made = template
            .interface_definitions(sources.path())
            .and_then(|template| template.items("code", "menu", [Message::new("_Other")]))
            .and_then(|template| {
                template.gtk_menu(
                    "GtkTextView's context menu",
                    [
                        Message::new("Tr_im"),
                        Message::new("Trim"),
                        Message::new("Wrap"),
                    ],
                )
            })
            .map(|_| ());
        assert!(made.is_ok(), "{made:?}");
        let directory =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        written(
            directory.path(),
            "atomos-example.pot",
            &template.catalogue().po(),
        );
        written(directory.path(), "untranslated.tsv", b"# none\n");
        written(directory.path(), "LINGUAS", b"de\n");
        let mut german = template.catalogue();
        german.entries[0].translations =
            vec!["Content-Type: text/plain; charset=UTF-8\n".to_owned()];
        german.entries[0].comments.clear();
        for entry in &mut german.entries[1..] {
            entry.translations = vec![
                match entry.identifier.as_str() {
                    "_Open" => "\u{d6}_ffnen",
                    "_Other" => "_Anderes",
                    "Tr_im" => "_K\u{fc}rzen",
                    "Trim" => "Ab_schneiden",
                    _ => "Umbrechen",
                }
                .to_owned(),
            ];
        }
        written(directory.path(), "de.po", &german.po());
        let read = Catalogues::load_in(directory.path(), &template, Mode::Compare)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let menu = format!(
            "{}: the menu menu",
            sources.path().join("window.ui").display()
        );
        let gtk = "GtkTextView's context menu";
        let keyed = "has an access key in a menu GTK builds, whose own items GTK's catalogues give theirs; give it none";
        assert_eq!(
            read.access_key_findings(),
            [
                format!("en: {gtk}: \"Tr_im\" {keyed}"),
                format!("de: {gtk}: \"_K\u{fc}rzen\" {keyed}"),
                format!("de: {gtk}: \"Ab_schneiden\" {keyed}"),
            ]
        );
        assert_eq!(
            read.access_key_notes(),
            [format!(
                "en: {menu}: \"_Other\" and \"_Open\" have one access key, \"o\", which GTK goes round between"
            )]
        );
    }

    /// Verifies: R9.5. Technique: state transition -- a catalogue merged by
    /// blessing. Oracle: the comment written before blessing.
    #[test]
    fn blessing_keeps_a_translator_s_comment_with_the_translation_it_keeps() {
        let directory = directory();
        let place = directory.path();
        let mut german = catalogue_in(&place.join("de.po"));
        german.entries[1].comments = vec!["Taken from GNOME's nautilus catalogue.".to_owned()];
        written(place, "de.po", &german.po());
        let _ = read(place, Mode::Bless);
        assert_eq!(
            catalogue_in(&place.join("de.po")).entries[1].comments,
            ["Taken from GNOME's nautilus catalogue."]
        );
    }

    #[test]
    fn a_directory_that_keeps_every_rule_has_no_finding() {
        let directory = directory();
        assert_eq!(
            findings(&read(directory.path(), Mode::Compare)),
            Vec::<String>::new()
        );
    }

    /// Verifies: R9.4, R9.5 (C-GENERATED-1, `ci/generated.tsv`).
    /// Technique: equivalence partitioning -- the two files blessing writes
    /// whole, the template and `LINGUAS`, and a catalogue begun empty, which
    /// takes the template's header. Oracle: C-GENERATED-1's reading,
    /// `@generated` in a comment among a file's first five lines.
    #[test]
    fn every_template_and_linguas_blessing_writes_carries_the_generated_mark() {
        let directory = directory();
        std::fs::remove_file(directory.path().join("atomos-example.pot"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        written(directory.path(), "LINGUAS", b"de\n");
        written(directory.path(), "nl.po", b"");
        let _ = read(directory.path(), Mode::Bless);
        let dutch = std::fs::read_to_string(directory.path().join("nl.po"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(!dutch.contains("@generated"), "{dutch}");
        for name in ["atomos-example.pot", "LINGUAS"] {
            let text = std::fs::read_to_string(directory.path().join(name))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert!(
                text.lines()
                    .take(5)
                    .any(|line| line.starts_with('#') && line.contains("@generated")),
                "{name} carries no mark among its first five lines: {text}"
            );
        }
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
                // A mnemonic's mark, which the name of a shortcut would
                // show: it goes.
                entry(None, "_Paste", "_Einf\u{fc}gen"),
                // Nor a message whose plural differs.
                Entry {
                    plural: Some("%d folders".to_owned()),
                    translations: vec!["%d Datei".to_owned(), "%d Dateien".to_owned()],
                    ..entry(None, "%d file", "")
                },
            ],
        };
        let found: Vec<(String, Vec<String>)> = merged(&template, &catalogue, &[], "de")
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
                // The key's own letter, where no word begins with it.
                ("_Restart".to_owned(), forms(&["Neusta_rt"])),
                ("Paste".to_owned(), forms(&["Einf\u{fc}gen"])),
                ("%d File".to_owned(), forms(&["", ""])),
            ]
        );
    }

    /// Verifies: R9.5. Technique: equivalence partitioning -- one word of
    /// each script the shipped catalogues write, the key's own letter at a
    /// word's start and inside one, a bracketed script with an ellipsis and
    /// a colon, and a translation with a key of its own. Oracle: GTK's
    /// reading of a mnemonic, and GNOME's catalogues' form of a key in
    /// Chinese, Japanese and Korean, `(_V)` after the text.
    #[test]
    fn a_translation_respelled_is_given_an_access_key_exactly_where_its_message_has_one() {
        let view = "_View Options";
        for (language, translation, keyed) in [
            ("de", "Ansichtsoptionen", "_Ansichtsoptionen"),
            (
                "it",
                "Opzioni di visualizzazione",
                "Opzioni di _visualizzazione",
            ),
            ("nl", "Weergaveopties", "Weerga_veopties"),
            (
                "ru",
                "\u{41f}\u{430}\u{440}\u{430}\u{43c}\u{435}\u{442}\u{440}\u{44b}",
                "_\u{41f}\u{430}\u{440}\u{430}\u{43c}\u{435}\u{442}\u{440}\u{44b}",
            ),
            (
                "el",
                "\u{395}\u{3c0}\u{3b9}\u{3bb}\u{3bf}\u{3b3}\u{3ad}\u{3c2}",
                "_\u{395}\u{3c0}\u{3b9}\u{3bb}\u{3bf}\u{3b3}\u{3ad}\u{3c2}",
            ),
            (
                "ar",
                "\u{62e}\u{64a}\u{627}\u{631}\u{627}\u{62a}",
                "_\u{62e}\u{64a}\u{627}\u{631}\u{627}\u{62a}",
            ),
            (
                "he",
                "\u{5d0}\u{5e4}\u{5e9}\u{5e8}\u{5d5}\u{5d9}\u{5d5}\u{5ea}",
                "_\u{5d0}\u{5e4}\u{5e9}\u{5e8}\u{5d5}\u{5d9}\u{5d5}\u{5ea}",
            ),
            (
                "hi",
                "\u{926}\u{943}\u{936}\u{94d}\u{92f}",
                "_\u{926}\u{943}\u{936}\u{94d}\u{92f}",
            ),
            (
                "bn",
                "\u{9a6}\u{9c3}\u{9b6}\u{9cd}\u{9af}",
                "_\u{9a6}\u{9c3}\u{9b6}\u{9cd}\u{9af}",
            ),
            (
                "ta",
                "\u{b95}\u{bbe}\u{b9f}\u{bcd}\u{b9a}\u{bbf}",
                "_\u{b95}\u{bbe}\u{b9f}\u{bcd}\u{b9a}\u{bbf}",
            ),
            (
                "th",
                "\u{e15}\u{e31}\u{e27}\u{e40}\u{e25}\u{e37}\u{e2d}\u{e01}",
                "_\u{e15}\u{e31}\u{e27}\u{e40}\u{e25}\u{e37}\u{e2d}\u{e01}",
            ),
            (
                "ka",
                "\u{10ee}\u{10d4}\u{10d3}\u{10d8}",
                "_\u{10ee}\u{10d4}\u{10d3}\u{10d8}",
            ),
            (
                "hy",
                "\u{534}\u{56b}\u{57f}\u{574}\u{561}\u{576}",
                "_\u{534}\u{56b}\u{57f}\u{574}\u{561}\u{576}",
            ),
            (
                "am",
                "\u{12e8}\u{12a5}\u{12ed}\u{1273}",
                "_\u{12e8}\u{12a5}\u{12ed}\u{1273}",
            ),
            (
                "zh_CN",
                "\u{89c6}\u{56fe}\u{9009}\u{9879}",
                "\u{89c6}\u{56fe}\u{9009}\u{9879}(_V)",
            ),
            (
                "ja",
                "\u{8868}\u{793a}\u{2026}",
                "\u{8868}\u{793a}(_V)\u{2026}",
            ),
            (
                "ko",
                "\u{bcf4}\u{ae30} \u{c635}\u{c158}:",
                "\u{bcf4}\u{ae30} \u{c635}\u{c158}(_V):",
            ),
            // A key of its own is the translator's, kept as it is.
            ("de", "Ansic_htsoptionen", "Ansic_htsoptionen"),
        ] {
            assert_eq!(
                super::keyed(view, translation, language, &[]),
                keyed,
                "{language}"
            );
        }
    }

    /// Verifies: R9.5. Technique: equivalence partitioning -- a sibling's
    /// key, the key's own letter a sibling holds, a message without a key,
    /// and a translation without a letter. Oracle: GTK's reading of a
    /// mnemonic, a doubled `_` an underscore shown.
    #[test]
    fn a_respelled_key_keeps_clear_of_its_siblings_and_a_mark_without_a_key_goes() {
        let view = "_View Options";
        // A sibling's key is not taken: the next word's first letter, then
        // any letter.
        let taken = ["a".to_owned(), "o".to_owned()];
        assert_eq!(
            super::keyed(view, "Ansicht Optionen", "de", &taken),
            "A_nsicht Optionen"
        );
        // Its own letter goes first, whatever a sibling holds.
        assert_eq!(
            super::keyed(view, "Weergaveopties", "nl", &["v".to_owned()]),
            "Weerga_veopties"
        );
        // A message without a key: the translation's mark goes, a doubled
        // one, an underscore shown, stays.
        assert_eq!(
            super::keyed("Paste", "_Einf\u{fc}gen", "de", &[]),
            "Einf\u{fc}gen"
        );
        assert_eq!(super::keyed("Paste", "A__B_c", "de", &[]), "A__Bc");
        // No letter at all: the key in brackets, as in Chinese.
        assert_eq!(super::keyed(view, "123", "de", &[]), "123(_V)");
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

    /// Verifies: R9.4. Technique: partition (a program's filled message
    /// translated with a placeholder too many, a fuzzy one, a plural
    /// translated without its placeholder; the kit's filled message, which
    /// no program names). Oracle: specification -- the filler's reading of
    /// a placeholder, `atomos_gettext::filled`.
    #[test]
    fn a_translation_with_a_placeholder_the_program_does_not_fill_is_found() {
        let kit = atomos_desktop_kit::translation::KEEP_RUNNING.message();
        let directory = directory();
        written(
            directory.path(),
            "de.po",
            &catalogue(&[
                ("Open", None, &["\u{d6}ffnen %f"], false),
                ("Save", None, &["Speichern %f"], true),
                ("%d File", Some("%d Files"), &["%d Datei", "Dateien"], false),
                (kit.identifier, None, &["_Weiterlaufen %f"], false),
            ]),
        );
        let catalogues = read(directory.path(), Mode::Compare);
        let kit_s = "de: \"_Keep Running\" is filled as \"_Weiterlaufen %f\", a placeholder the \
                     program does not fill; write the translation's placeholders as the original's";
        assert_eq!(
            catalogues.unfilled_placeholders(&[OPEN, SAVE, FILES]),
            [
                "de: \"Open\" is filled as \"\u{d6}ffnen %f\", a placeholder the program does not fill; \
                 write the translation's placeholders as the original's",
                kit_s,
            ]
        );
        assert_eq!(catalogues.unfilled_placeholders(&[SAVE]), [kit_s]);
    }

    /// Verifies: R9.4. Technique: equivalence partitioning -- the Arabic
    /// percent sign alone and beside an unfilled one. Oracle: the number of
    /// percent signs of the filled original.
    #[test]
    fn a_percent_sign_written_in_the_language_s_own_script_is_the_original_s() {
        const PERCENT: Message = Message::new("%s%%");
        let directory = directory();
        written(
            directory.path(),
            "de.po",
            &catalogue(&[("%s%%", None, &["%s\u{66a}"], false)]),
        );
        let catalogues = read(directory.path(), Mode::Compare);
        assert_eq!(
            catalogues.unfilled_placeholders(&[PERCENT]),
            Vec::<String>::new()
        );
        written(
            directory.path(),
            "de.po",
            &catalogue(&[("%s%%", None, &["%s\u{66a}%%"], false)]),
        );
        let catalogues = read(directory.path(), Mode::Compare);
        assert_eq!(
            catalogues.unfilled_placeholders(&[PERCENT]),
            [
                "de: \"%s%%\" is filled as \"1\u{66a}%\", a placeholder the program does not fill; \
                 write the translation's placeholders as the original's",
            ]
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
        // The template's header, without its comments: the mark is the
        // template's alone.
        assert_eq!(
            portuguese.entries[0],
            Entry {
                comments: Vec::new(),
                ..template().catalogue().entries[0].clone()
            }
        );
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
