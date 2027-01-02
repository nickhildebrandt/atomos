// SPDX-License-Identifier: Apache-2.0

//! No fold loses a translation: `validate fold` after every pick, and
//! `validate fold --base <base> <pin>` over a pin, prove that every message
//! translated before is translated after, wherever the template still
//! holds it (roadmap M3.342; decision 0105 and R9.5, the desktop always
//! fully translated).
//!
//! A message -- its context and its identifier -- is translated where its
//! catalogue's entry is present, not fuzzy, and every form of it said, as
//! atomos-gettext's one reader of the format reads the file
//! ([`atomos_gettext::Entry::translated`]). A catalogue is a `.po` file,
//! and its template the one `.pot` beside it, which the app's catalogue
//! test merges every catalogue from (`cargo xtask build golden --package
//! <package> --test translations`, the command `ci/generated.tsv` names for
//! it); a `.po` with no template beside it -- a test's fixture, a fuzz
//! target's seed -- is merged from none, and no message stands in a
//! template of it.
//!
//! - **At every pick:** for every catalogue of the result the four trees do
//!   not hold alike, every message translated on ours (the stack before
//!   the pick) or on theirs (the block's commit) that the result's template
//!   holds is translated in the result. Where both sides translate it, and
//!   differently, either form passes: which one stands is the fold's
//!   resolution.
//! - **At a pin:** for every catalogue the pin holds otherwise than its
//!   base, every message translated at the base that the pin's template
//!   holds is translated at the pin -- the fold's last step before a
//!   train's generated files are made anew.
//!
//! The check is a set inclusion over every catalogue, never a search for a
//! word, and it excepts nothing: the desktop is always fully translated
//! (R9.5), so a translation that is wrong is replaced by the right one,
//! never removed to leave its message untranslated. A catalogue, a
//! template or a side that does not read -- not UTF-8 among it -- is a
//! finding of its own: what cannot be read proves nothing.
//!
//! A catalogue is matched across the trees by its path: one a side holds
//! at another path, or not at all, has none of that side's translations to
//! keep, and one the result no longer holds is no catalogue of the
//! result's -- a language dropped is `LINGUAS`'s and its trailer's
//! (`Languages-Dropped`, atomos-conformance's rule of R9.5).
//!
//! Train D lost 51 of the Camera's German translations so, at one pick of
//! its fold (escape ESC-14): a block written on an older base replaced
//! `po/de.po` whole, and every check `validate fold` had then passed it.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use atomos_conformance::generated::{REGISTRY, Registered, registered};
use atomos_gettext::{Catalogue, Entry};
use atomos_output::Output;

use super::Error;
use super::check::{OURS, RESULT, THEIRS, reported, short};
use crate::repository;

/// The tree a translation was read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// A pin's base.
    Base,
    /// The stack before the pick.
    Ours,
    /// The block's commit.
    Theirs,
}

impl Side {
    /// Its name, as the fold's messages say it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Base => "the base",
            Self::Ours => "ours",
            Self::Theirs => "theirs",
        }
    }
}

/// How the result holds a message a side translated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Held {
    /// It holds no entry of it.
    Absent,
    /// Its entry is fuzzy, which the C library is never handed.
    Fuzzy,
    /// A form of its entry is empty.
    Unsaid,
}

impl Held {
    /// What it is, said of the result, which `named` names.
    #[must_use]
    pub fn said(self, named: &str) -> String {
        match self {
            Self::Absent => format!("is absent from {named}"),
            Self::Fuzzy => format!("is fuzzy in {named}"),
            Self::Unsaid => format!("has a form left empty in {named}"),
        }
    }
}

/// A message a side translated, that the result's template holds, and
/// that the result does not translate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lost {
    /// Its context (`msgctxt`), where it has one.
    pub context: Option<String>,
    /// Its identifier (`msgid`).
    pub identifier: String,
    /// Each side that translated it, in the order they were given.
    pub sides: Vec<Side>,
    /// How the result holds it.
    pub held: Held,
}

/// A message's key: its context and its identifier.
type Key<'a> = (Option<&'a str>, &'a str);

/// Each entry of `catalogue` by its key.
fn keyed(catalogue: &Catalogue) -> BTreeMap<Key<'_>, &Entry> {
    catalogue
        .entries
        .iter()
        .map(|entry| ((entry.context.as_deref(), entry.identifier.as_str()), entry))
        .collect()
}

/// Every message of `template` -- the header aside -- that a catalogue of
/// `sides` translates and `result` does not, in the template's order.
#[must_use]
pub fn lost(template: &Catalogue, result: &Catalogue, sides: &[(Side, &Catalogue)]) -> Vec<Lost> {
    let result = keyed(result);
    let sides: Vec<(Side, BTreeMap<Key<'_>, &Entry>)> = sides
        .iter()
        .map(|(side, catalogue)| (*side, keyed(catalogue)))
        .collect();
    template
        .entries
        .iter()
        .filter(|wanted| !wanted.identifier.is_empty())
        .filter_map(|wanted| {
            let key = (wanted.context.as_deref(), wanted.identifier.as_str());
            let translated: Vec<Side> = sides
                .iter()
                .filter(|(_, entries)| entries.get(&key).is_some_and(|entry| entry.translated()))
                .map(|(side, _)| *side)
                .collect();
            if translated.is_empty() {
                return None;
            }
            let held = match result.get(&key) {
                Some(entry) if entry.translated() => return None,
                Some(entry) if entry.fuzzy => Held::Fuzzy,
                Some(_) => Held::Unsaid,
                None => Held::Absent,
            };
            Some(Lost {
                context: wanted.context.clone(),
                identifier: wanted.identifier.clone(),
                sides: translated,
                held,
            })
        })
        .collect()
}

/// What keeps a catalogue of the result from holding every translation it
/// is to hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// A message a side translated that the result does not.
    Lost {
        /// The catalogue.
        path: String,
        /// What the result is named: the result of a pick, or the pin.
        named: &'static str,
        /// Its template.
        template: String,
        /// The command `ci/generated.tsv` names for the template, where it
        /// names one.
        generator: Option<String>,
        /// The message.
        lost: Lost,
    },
    /// A version that atomos-gettext's reader refuses.
    Unread {
        /// The catalogue.
        path: String,
        /// Which version: a side's, the result's or the template's.
        version: &'static str,
        /// What the reader said.
        said: String,
    },
    /// More than one template beside a catalogue.
    Templates {
        /// The catalogue.
        path: String,
        /// Each template beside it.
        templates: Vec<String>,
    },
}

impl fmt::Display for Finding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Lost {
                path,
                named,
                template,
                generator,
                lost,
            } => {
                let message = lost.context.as_ref().map_or_else(
                    || format!("msgid {:?}", lost.identifier),
                    |context| format!("msgctxt {context:?} msgid {:?}", lost.identifier),
                );
                let sides: Vec<&str> = lost.sides.iter().map(|side| side.word()).collect();
                let whose: Vec<String> = sides.iter().map(|side| format!("{side}'s")).collect();
                let merge = generator.as_ref().map_or_else(
                    || format!("by the command ci/generated.tsv is to name for {template}"),
                    |generator| format!("by `{generator}`"),
                );
                write!(
                    formatter,
                    "{path}: {message}, translated by {}, {}: take {} translation, then merge \
                     {template} into the catalogue again {merge}",
                    sides.join(" and "),
                    lost.held.said(named),
                    whose.join(" or "),
                )
            }
            Self::Unread {
                path,
                version,
                said,
            } => write!(
                formatter,
                "{path}: {version}'s version is no catalogue atomos-gettext reads, so nothing \
                 of its translations is proven: {said}"
            ),
            Self::Templates { path, templates } => write!(
                formatter,
                "{path}: {} templates beside it ({}): a catalogue is merged from one",
                templates.len(),
                templates.join(", ")
            ),
        }
    }
}

/// One catalogue of the result: its path, its text, and each side's text,
/// `None` where the side holds no such file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Catalogued {
    /// The path.
    pub path: String,
    /// What the result is named: the result of a pick, or the pin.
    pub named: &'static str,
    /// The result's text.
    pub result: Vec<u8>,
    /// Each side's text.
    pub sides: Vec<(Side, Option<Vec<u8>>)>,
}

/// Whether `path` is a catalogue's: a `.po` file.
#[must_use]
pub fn is_catalogue(path: &str) -> bool {
    Path::new(path)
        .extension()
        .is_some_and(|extension| extension == "po")
}

/// Whether `path` is a template's: a `.pot` file.
fn is_template(path: &str) -> bool {
    Path::new(path)
        .extension()
        .is_some_and(|extension| extension == "pot")
}

/// Whether the file at `path` is one a catalogue is judged by: a template,
/// or the registry of generated files, which names its command.
#[must_use]
pub fn is_source(path: &str) -> bool {
    is_template(path) || path == REGISTRY
}

/// The templates of `paths`, each directory's in order of their paths, by
/// the directory they lie in: grouped once, so that a catalogue's are
/// looked up by its directory, never by a walk of every file.
fn templates<'a>(paths: impl Iterator<Item = &'a str>) -> BTreeMap<&'a Path, Vec<&'a str>> {
    let mut templates: BTreeMap<&Path, Vec<&str>> = BTreeMap::new();
    // A template's path names a file, so it has a directory, the root's
    // the empty one.
    let placed = paths
        .filter(|path| is_template(path))
        .filter_map(|path| Some((Path::new(path).parent()?, path)));
    for (directory, path) in placed {
        templates.entry(directory).or_default().push(path);
    }
    for paths in templates.values_mut() {
        paths.sort_unstable();
    }
    templates
}

/// The templates beside the catalogue at `path`, as [`templates`] grouped
/// them.
fn beside<'a>(templates: &BTreeMap<&Path, Vec<&'a str>>, path: &str) -> Vec<&'a str> {
    Path::new(path)
        .parent()
        .and_then(|directory| templates.get(directory))
        .cloned()
        .unwrap_or_default()
}

/// A version the reader refused: which it was, and what the reader said.
type Refused = (&'static str, String);

/// `written`, `version`'s text, read as a catalogue, or which version it
/// was and what the reader said of it.
fn read(version: &'static str, written: &[u8]) -> Result<Catalogue, Refused> {
    atomos_gettext::read(written).map_err(|error| (version, atomos_error::said(&error)))
}

/// `catalogue` judged against `templates`, each template beside it with its
/// text, and the command the registry names for the template: whether it
/// is judged -- it has a template beside it -- and what is found.
#[must_use]
pub fn judge(
    catalogue: &Catalogued,
    templates: &[(&str, &[u8])],
    generator: Option<&str>,
) -> (bool, Vec<Finding>) {
    let path = catalogue.path.as_str();
    let (template_path, template) = match templates {
        [] => return (false, Vec::new()),
        [(template_path, template)] => (*template_path, *template),
        _ => {
            return (
                true,
                vec![Finding::Templates {
                    path: path.to_owned(),
                    templates: templates
                        .iter()
                        .map(|(path, _)| (*path).to_owned())
                        .collect(),
                }],
            );
        }
    };
    let template = read("the template", template);
    let result = read(catalogue.named, &catalogue.result);
    // A side without the file translated nothing.
    let sides: Vec<(Side, Result<Catalogue, Refused>)> = catalogue
        .sides
        .iter()
        .map(|(side, text)| {
            let read = text
                .as_deref()
                .map_or_else(|| Ok(Catalogue::default()), |text| read(side.word(), text));
            (*side, read)
        })
        .collect();
    let readable: Vec<(Side, &Catalogue)> = sides
        .iter()
        .filter_map(|(side, read)| read.as_ref().ok().map(|catalogue| (*side, catalogue)))
        .collect();
    let (Ok(template), Ok(result), true) = (&template, &result, readable.len() == sides.len())
    else {
        let unread = [template.err(), result.err()]
            .into_iter()
            .flatten()
            .chain(sides.into_iter().filter_map(|(_, read)| read.err()))
            .map(|(version, said)| Finding::Unread {
                path: path.to_owned(),
                version,
                said,
            })
            .collect();
        return (true, unread);
    };
    let found = lost(template, result, &readable)
        .into_iter()
        .map(|lost| Finding::Lost {
            path: path.to_owned(),
            named: catalogue.named,
            template: template_path.to_owned(),
            generator: generator.map(str::to_owned),
            lost,
        })
        .collect();
    (true, found)
}

/// The command `rows` -- the registry's -- names for `template`: its own
/// row's, or that of a directory it lies in.
#[must_use]
pub fn generator<'a>(rows: &'a [Registered], template: &str) -> Option<&'a str> {
    rows.iter()
        .find(|row| {
            row.path == template || (row.path.ends_with('/') && template.starts_with(&row.path))
        })
        .map(|row| row.generator.as_str())
}

/// Each of `catalogues` judged against its template in `listing` -- the
/// result's files, each an object and a path, of which its templates and
/// its registry are read -- in the repository at `root`: how many have a
/// template beside them, and what is found.
///
/// # Errors
///
/// Git could not be asked.
fn judged(
    root: &Path,
    listing: &[(String, String)],
    catalogues: &[Catalogued],
) -> Result<(usize, Vec<Finding>), Error> {
    let objects: BTreeMap<&str, &str> = listing
        .iter()
        .filter(|(_, path)| is_source(path))
        .map(|(object, path)| (path.as_str(), object.as_str()))
        .collect();
    let grouped = templates(objects.keys().copied());
    let besides: Vec<Vec<&str>> = catalogues
        .iter()
        .map(|catalogue| beside(&grouped, &catalogue.path))
        .collect();
    let mut wanted: Vec<&str> = besides.iter().flatten().copied().collect();
    wanted.push(REGISTRY);
    wanted.sort_unstable();
    wanted.dedup();
    let (wanted, asked): (Vec<&str>, Vec<String>) = wanted
        .into_iter()
        .filter_map(|path| Some((path, (*objects.get(path)?).to_owned())))
        .unzip();
    let texts: BTreeMap<&str, Vec<u8>> = wanted
        .into_iter()
        .zip(repository::objects(root, &asked)?)
        .collect();
    let rows: Vec<Registered> = texts
        .get(REGISTRY)
        .map_or_else(Vec::new, |text| registered(&String::from_utf8_lossy(text)));
    let mut counted = 0;
    let mut found = Vec::new();
    for (catalogue, templates) in catalogues.iter().zip(&besides) {
        let templates: Vec<(&str, &[u8])> = templates
            .iter()
            .map(|path| (*path, texts.get(path).map_or(&[][..], Vec::as_slice)))
            .collect();
        let generator = templates
            .first()
            .and_then(|(path, _)| generator(&rows, path));
        let (judged, findings) = judge(catalogue, &templates, generator);
        counted += usize::from(judged);
        found.extend(findings);
    }
    Ok((counted, found))
}

/// The pick's catalogues of `objects` -- the four trees' objects of every
/// catalogue they do not hold alike, read whole, whatever their bytes --
/// each the result holds, judged against its template in the index of the
/// repository at `root`, ours and theirs its sides: how many were judged,
/// and what is found.
///
/// # Errors
///
/// Git could not be asked.
pub fn picked(
    root: &Path,
    objects: &BTreeMap<String, [Option<String>; 4]>,
    sources: &[(String, String)],
) -> Result<(usize, Vec<Finding>), Error> {
    let held: Vec<(&String, &[Option<String>; 4])> = objects
        .iter()
        .filter(|(_, objects)| objects[RESULT].is_some())
        .collect();
    if held.is_empty() {
        return Ok((0, Vec::new()));
    }
    let asked: Vec<String> = held
        .iter()
        .flat_map(|(_, objects)| [OURS, THEIRS, RESULT].map(|at| objects[at].clone()))
        .flatten()
        .collect();
    let mut read = repository::objects(root, &asked)?.into_iter();
    let mut catalogues = Vec::with_capacity(held.len());
    for (path, objects) in held {
        let [ours, theirs, result] =
            [OURS, THEIRS, RESULT].map(|at| objects[at].as_ref().and_then(|_| read.next()));
        catalogues.push(Catalogued {
            path: path.clone(),
            named: "the result",
            result: result.unwrap_or_default(),
            sides: vec![(Side::Ours, ours), (Side::Theirs, theirs)],
        });
    }
    judged(root, sources, &catalogues)
}

/// The catalogues `pin` holds otherwise than `base`, both commits of the
/// repository at `root`, each judged against its template at the pin, the
/// base its side: how many were judged, and what is found. A catalogue the
/// base did not hold has no translation of the base's to keep.
///
/// # Errors
///
/// Git could not be asked.
pub fn pinned(root: &Path, base: &str, pin: &str) -> Result<(usize, Vec<Finding>), Error> {
    let based: BTreeMap<String, String> = repository::files(root, Some(base))?
        .into_iter()
        .map(|(object, path)| (path, object))
        .collect();
    let listing = repository::files(root, Some(pin))?;
    let changed: Vec<(&str, &str, &str)> = listing
        .iter()
        .filter(|(_, path)| is_catalogue(path))
        .filter_map(|(object, path)| {
            let before = based.get(path)?;
            (before != object).then_some((path.as_str(), before.as_str(), object.as_str()))
        })
        .collect();
    if changed.is_empty() {
        return Ok((0, Vec::new()));
    }
    let asked: Vec<String> = changed
        .iter()
        .flat_map(|(_, before, after)| [(*before).to_owned(), (*after).to_owned()])
        .collect();
    let mut read = repository::objects(root, &asked)?.into_iter();
    let mut catalogues = Vec::with_capacity(changed.len());
    for (path, _, _) in changed {
        let before = read.next().unwrap_or_default();
        let after = read.next().unwrap_or_default();
        catalogues.push(Catalogued {
            path: path.to_owned(),
            named: "the pin",
            result: after,
            sides: vec![(Side::Base, Some(before))],
        });
    }
    judged(root, &listing, &catalogues)
}

/// `validate fold --base <base> <pin>`, said on `output`: how many of its
/// parts failed -- its one, the translations.
///
/// # Errors
///
/// A name that is no commit, or the trees could not be read.
pub fn check_pin(root: &Path, base: &str, pin: &str, output: &Output) -> Result<usize, Error> {
    let [base, pin] = [
        super::check::commit(root, base)?,
        super::check::commit(root, pin)?,
    ];
    output.note(&format!(
        "the pin {} against its base {}: the translations alone",
        short(&pin),
        short(&base)
    ));
    let (catalogues, found) = pinned(root, &base, &pin)?;
    let held = reported(
        output,
        &format!(
            "every message the base translated is translated at the pin, where its template \
             holds it ({catalogues} catalogue(s) judged)"
        ),
        found.iter().map(ToString::to_string).collect(),
    );
    Ok(usize::from(!held))
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use atomos_gettext::{Catalogue, Entry};
    use proptest::prelude::{Just, Strategy, prop_oneof, proptest};

    use super::{
        Catalogued, Finding, Held, Lost, Side, beside, is_catalogue, is_source, judge, lost,
        templates,
    };

    const HEADER: &str = "msgid \"\"\nmsgstr \"\"\n\"Content-Type: text/plain; charset=UTF-8\\n\"\n\"Plural-Forms: nplurals=2; plural=(n != 1);\\n\"\n\n";

    const PATH: &str = "crates/atomos-camera/po/de.po";

    const TEMPLATE: &str = "crates/atomos-camera/po/atomos-camera.pot";

    const BLESS: &str = "cargo xtask build golden --package atomos-camera --test translations";

    /// A catalogue of `entries`, each written as a PO file writes it, after
    /// a header.
    fn po(entries: &[&str]) -> Vec<u8> {
        let mut text = HEADER.to_owned();
        for entry in entries {
            text.push_str(entry);
            text.push_str("\n\n");
        }
        text.into_bytes()
    }

    /// The template of `messages`, each written `msgid "<message>"`.
    fn template(messages: &[&str]) -> Vec<u8> {
        let entries: Vec<String> = messages
            .iter()
            .map(|message| format!("{message}\nmsgstr \"\""))
            .collect();
        po(&entries.iter().map(String::as_str).collect::<Vec<_>>())
    }

    /// What judging `result` against `template` with `ours` and `theirs` as
    /// its sides finds, each finding said.
    fn found(
        template: &[u8],
        ours: Option<&[u8]>,
        theirs: Option<&[u8]>,
        result: &[u8],
    ) -> Vec<String> {
        let catalogue = Catalogued {
            path: PATH.to_owned(),
            named: "the result",
            result: result.to_vec(),
            sides: vec![
                (Side::Ours, ours.map(<[u8]>::to_vec)),
                (Side::Theirs, theirs.map(<[u8]>::to_vec)),
            ],
        };
        let (judged, findings) = judge(&catalogue, &[(TEMPLATE, template)], Some(BLESS));
        assert!(judged, "a catalogue with its template beside it is judged");
        findings.iter().map(ToString::to_string).collect()
    }

    const AUTOMATIC: &str = "msgid \"Automatic (recommended)\"";

    /// Verifies: M3.342. Technique: scenario -- train D's pick: theirs a
    /// catalogue made on an older base, without a message ours translated,
    /// taken whole into the result. Oracle: specification (the brief's
    /// cases, written by hand).
    #[test]
    fn a_translation_ours_held_and_the_result_took_theirs_without_is_found() {
        let template = template(&[AUTOMATIC, "msgid \"General\""]);
        let ours = po(&[
            "msgid \"General\"\nmsgstr \"Allgemein\"",
            "msgid \"Automatic (recommended)\"\nmsgstr \"Automatisch (empfohlen)\"",
        ]);
        let theirs = po(&["msgid \"General\"\nmsgstr \"Allgemein\""]);
        assert_eq!(
            found(&template, Some(&ours), Some(&theirs), &theirs),
            [format!(
                "{PATH}: msgid \"Automatic (recommended)\", translated by ours, is absent from \
                 the result: take ours's translation, then merge {TEMPLATE} into the catalogue \
                 again by `{BLESS}`"
            )]
        );
        // Theirs's translation lost is found as theirs's; a side without the
        // file translated nothing.
        assert_eq!(
            found(&template, None, Some(&ours), &theirs),
            [format!(
                "{PATH}: msgid \"Automatic (recommended)\", translated by theirs, is absent from \
                 the result: take theirs's translation, then merge {TEMPLATE} into the catalogue \
                 again by `{BLESS}`"
            )]
        );
        // Kept, nothing is found.
        assert_eq!(
            found(&template, Some(&ours), Some(&theirs), &ours),
            Vec::<String>::new()
        );
    }

    /// Verifies: M3.342. Technique: partition -- how the
    /// result holds a message a side translated: fuzzy, a form empty, an
    /// empty translation; and its header, fuzzy or absent, which is none. Oracle: specification (atomos-gettext's
    /// `translated`: present, not fuzzy, every form said).
    #[test]
    fn a_fuzzy_or_empty_entry_in_the_result_is_no_translation() {
        let template = template(&[AUTOMATIC]);
        let ours = po(&["msgid \"Automatic (recommended)\"\nmsgstr \"Automatisch (empfohlen)\""]);
        let fuzzy = po(&["#, fuzzy\nmsgid \"Automatic (recommended)\"\nmsgstr \"Automatisch\""]);
        let empty = po(&["msgid \"Automatic (recommended)\"\nmsgstr \"\""]);
        let said = |result: &[u8]| found(&template, Some(&ours), Some(&ours), result);
        assert_eq!(
            said(&fuzzy),
            [format!(
                "{PATH}: msgid \"Automatic (recommended)\", translated by ours and theirs, is fuzzy \
                 in the result: take ours's or theirs's translation, then merge {TEMPLATE} into \
                 the catalogue again by `{BLESS}`"
            )]
        );
        assert!(said(&empty)[0].contains("has a form left empty in the result"));
        // A side's fuzzy or empty entry was no translation to keep.
        assert_eq!(
            found(&template, Some(&fuzzy), Some(&empty), &empty),
            Vec::<String>::new()
        );
        // The header is no message: a result whose header msgmerge left
        // fuzzy, or that has none, loses no translation the sides' plain
        // headers held.
        let translated = "msgid \"Automatic (recommended)\"\nmsgstr \"Automatisch (empfohlen)\"\n";
        let fuzzy_header = format!("#, fuzzy\n{HEADER}{translated}");
        assert_eq!(said(fuzzy_header.as_bytes()), Vec::<String>::new());
        assert_eq!(said(translated.as_bytes()), Vec::<String>::new());
    }

    /// Verifies: M3.342. Technique: partition -- both sides
    /// translate alike, or differently; theirs takes the message out of the
    /// template. Oracle: specification (either side's form passes; a
    /// message the result's template does not hold is none to keep).
    #[test]
    fn either_side_s_translation_passes_and_a_message_out_of_the_template_is_none() {
        let template = template(&[AUTOMATIC]);
        let ours = po(&["msgid \"Automatic (recommended)\"\nmsgstr \"Automatisch (empfohlen)\""]);
        let theirs = po(&["msgid \"Automatic (recommended)\"\nmsgstr \"Automatisch\""]);
        for result in [&ours, &theirs] {
            assert_eq!(
                found(&template, Some(&ours), Some(&theirs), result),
                Vec::<String>::new()
            );
        }
        assert_eq!(
            found(&template, Some(&ours), Some(&ours), &ours),
            Vec::<String>::new()
        );
        // Theirs took the message out of the code, and the template merged
        // again lost it: the result need not hold it.
        let without = template_of_none();
        assert_eq!(
            found(&without, Some(&ours), Some(&po(&[])), &po(&[])),
            Vec::<String>::new()
        );
    }

    /// A template of no message: its header alone.
    fn template_of_none() -> Vec<u8> {
        po(&[])
    }

    /// Verifies: M3.342. Technique: boundary -- a plural message
    /// with its every form, and with its last left empty. Oracle:
    /// specification (every form said).
    #[test]
    fn a_plural_message_is_translated_in_its_every_form() {
        let message = "msgid \"%d picture\"\nmsgid_plural \"%d pictures\"";
        let template = po(&[&format!("{message}\nmsgstr[0] \"\"\nmsgstr[1] \"\"")]);
        let whole = po(&[&format!(
            "{message}\nmsgstr[0] \"%d Bild\"\nmsgstr[1] \"%d Bilder\""
        )]);
        let partial = po(&[&format!("{message}\nmsgstr[0] \"%d Bild\"\nmsgstr[1] \"\"")]);
        assert_eq!(
            found(&template, Some(&whole), None, &whole),
            Vec::<String>::new()
        );
        assert_eq!(
            found(&template, Some(&whole), None, &partial),
            [format!(
                "{PATH}: msgid \"%d picture\", translated by ours, has a form left empty in the \
                 result: take ours's translation, then merge {TEMPLATE} into the catalogue again \
                 by `{BLESS}`"
            )]
        );
        // The side whose form was empty translated nothing.
        assert_eq!(
            found(&template, Some(&partial), None, &partial),
            Vec::<String>::new()
        );
    }

    /// Verifies: M3.342. Technique: partition -- one text in
    /// two contexts and in none. Oracle: specification (a message is its
    /// context and its identifier).
    #[test]
    fn contexts_are_kept_apart() {
        let template = template(&["msgctxt \"quality step\"\nmsgid \"Best\"", "msgid \"Best\""]);
        let ours = po(&[
            "msgctxt \"quality step\"\nmsgid \"Best\"\nmsgstr \"Beste\"",
            "msgid \"Best\"\nmsgstr \"Am besten\"",
        ]);
        let result = po(&[
            "msgctxt \"rating\"\nmsgid \"Best\"\nmsgstr \"Beste\"",
            "msgid \"Best\"\nmsgstr \"Am besten\"",
        ]);
        assert_eq!(
            found(&template, Some(&ours), None, &result),
            [format!(
                "{PATH}: msgctxt \"quality step\" msgid \"Best\", translated by ours, is absent \
                 from the result: take ours's translation, then merge {TEMPLATE} into the \
                 catalogue again by `{BLESS}`"
            )]
        );
    }

    /// Verifies: M3.342. Technique: partition -- a version the reader
    /// refuses, two templates, none, and a template the registry names no
    /// command for. Oracle: specification (what cannot be read proves
    /// nothing; a catalogue is merged from its one template).
    #[test]
    fn what_cannot_be_read_or_has_no_one_template_is_said() {
        let template = template(&[AUTOMATIC]);
        let ours = po(&["msgid \"Automatic (recommended)\"\nmsgstr \"Automatisch (empfohlen)\""]);
        let broken = b"msgid \"Automatic (recommended)\"\n".to_vec();
        assert_eq!(
            found(&template, Some(&broken), Some(&ours), &broken),
            [
                format!(
                    "{PATH}: the result's version is no catalogue atomos-gettext reads, so \
                     nothing of its translations is proven: line 1: the entry has no msgstr"
                ),
                format!(
                    "{PATH}: ours's version is no catalogue atomos-gettext reads, so nothing of \
                     its translations is proven: line 1: the entry has no msgstr"
                ),
            ]
        );
        assert_eq!(
            found(&broken, Some(&ours), None, &ours),
            [format!(
                "{PATH}: the template's version is no catalogue atomos-gettext reads, so nothing \
                 of its translations is proven: line 1: the entry has no msgstr"
            )]
        );
        let catalogue = Catalogued {
            path: PATH.to_owned(),
            named: "the result",
            result: po(&[]),
            sides: vec![(Side::Ours, Some(ours.clone()))],
        };
        // A `.po` with no template beside it is merged from none.
        assert_eq!(judge(&catalogue, &[], Some(BLESS)), (false, Vec::new()));
        let two = [
            (TEMPLATE, &template[..]),
            ("crates/atomos-camera/po/b.pot", &template[..]),
        ];
        let (judged, findings) = judge(&catalogue, &two, Some(BLESS));
        assert!(judged);
        assert_eq!(
            findings,
            [Finding::Templates {
                path: PATH.to_owned(),
                templates: vec![
                    TEMPLATE.to_owned(),
                    "crates/atomos-camera/po/b.pot".to_owned()
                ],
            }]
        );
        assert_eq!(
            findings[0].to_string(),
            format!(
                "{PATH}: 2 templates beside it ({TEMPLATE}, crates/atomos-camera/po/b.pot): a \
                 catalogue is merged from one"
            )
        );
        let (_, unnamed) = judge(&catalogue, &[(TEMPLATE, &template[..])], None);
        assert_eq!(
            unnamed.iter().map(ToString::to_string).collect::<Vec<_>>(),
            [format!(
                "{PATH}: msgid \"Automatic (recommended)\", translated by ours, is absent from \
                 the result: take ours's translation, then merge {TEMPLATE} into the catalogue \
                 again by the command ci/generated.tsv is to name for {TEMPLATE}"
            )]
        );
    }

    /// Verifies: M3.342. Technique: partition -- the base's translation, a
    /// pin's side. Oracle: specification (the base's to take).
    #[test]
    fn the_base_s_translation_is_the_pin_s_to_keep() {
        let template = template(&[AUTOMATIC]);
        let base = po(&["msgid \"Automatic (recommended)\"\nmsgstr \"Automatisch (empfohlen)\""]);
        let catalogue = Catalogued {
            path: PATH.to_owned(),
            named: "the pin",
            result: po(&[]),
            sides: vec![(Side::Base, Some(base))],
        };
        let (_, findings) = judge(&catalogue, &[(TEMPLATE, &template[..])], Some(BLESS));
        assert_eq!(
            findings.iter().map(ToString::to_string).collect::<Vec<_>>(),
            [format!(
                "{PATH}: msgid \"Automatic (recommended)\", translated by the base, is absent \
                 from the pin: take the base's translation, then merge {TEMPLATE} into the \
                 catalogue again by `{BLESS}`"
            )]
        );
    }

    /// Verifies: M3.342. Technique: partition -- a catalogue, a template
    /// beside it, in another directory, and a file of neither. Oracle:
    /// specification (a catalogue is a `.po` file, its template the `.pot`
    /// beside it).
    #[test]
    fn a_catalogue_is_a_po_file_and_its_template_the_pot_beside_it() {
        assert!(is_catalogue(PATH) && is_catalogue("de.po"));
        assert!(!is_catalogue(TEMPLATE) && !is_catalogue("po/LINGUAS") && !is_catalogue("a.pox"));
        assert!(is_source(TEMPLATE) && is_source("ci/generated.tsv"));
        assert!(!is_source(PATH) && !is_source("ci/other.tsv"));
        let paths = [
            "crates/atomos-camera/po/z.pot",
            TEMPLATE,
            "crates/atomos-camera/po/LINGUAS",
            "crates/atomos-camera/po/old/x.pot",
            "crates/atomos-clocks/po/atomos-clocks.pot",
            "a.pot",
            "po/b.pot",
        ];
        let grouped = templates(paths.into_iter());
        // Grouped once by directory (camera's two, clocks, po, the root), each in order.
        assert_eq!(grouped.len(), 5);
        assert_eq!(
            beside(&grouped, PATH),
            [TEMPLATE, "crates/atomos-camera/po/z.pot"]
        );
        assert_eq!(beside(&grouped, "de.po"), ["a.pot"]);
        assert_eq!(
            beside(&grouped, "crates/atomos-weather/po/de.po"),
            Vec::<&str>::new()
        );
    }

    /// Verifies: M3.342. Technique: partition -- a template's own row, a
    /// directory's, another file's, and none. Oracle: specification (the
    /// registry names a file, or a directory every file of which it
    /// writes).
    #[test]
    fn the_template_s_command_is_its_row_s_or_its_directory_s() {
        let row = |path: &str, generator: &str| super::Registered {
            path: path.to_owned(),
            generator: generator.to_owned(),
            held: false,
            derived: false,
            part: false,
        };
        let rows = [
            row("crates/atomos-camera/po/atomos-camera.pot", BLESS),
            row(
                "crates/atomos-clocks/po/",
                "cargo xtask build golden --package atomos-clocks --test translations",
            ),
            row(
                "crates/atomos-clocks/po",
                "cargo xtask build generated never",
            ),
        ];
        assert_eq!(super::generator(&rows, TEMPLATE), Some(BLESS));
        assert_eq!(
            super::generator(&rows, "crates/atomos-clocks/po/atomos-clocks.pot"),
            Some("cargo xtask build golden --package atomos-clocks --test translations")
        );
        assert_eq!(
            super::generator(&rows, "crates/atomos-weather/po/w.pot"),
            None
        );
    }

    /// Train D's Camera catalogue, at the stack before its pick.
    const STACK: &[u8] = include_bytes!("../../tests/fixtures/translation/camera-de-stack.po");

    /// Train D's Camera catalogue after its pick, which is the picked
    /// block's own, byte for byte: Git took theirs whole.
    const PICKED: &[u8] = include_bytes!("../../tests/fixtures/translation/camera-de-picked.po");

    /// The Camera's template after the pick, kept apart from the
    /// catalogues: beside them it would make them a catalogue merged from
    /// it, which every later pick holds.
    const CAMERA: &[u8] = include_bytes!("../../tests/fixtures/fold/camera.pot");

    /// The 51 messages train D's pick of ddb9b55090c lost, as clarity
    /// round 15 counted them on a build machine with a reader of its own
    /// (~/tcc/offload-logs/clarity-r15/own-captures/lost2-run.log).
    const LOST_AT_D: [(Option<&str>, &str); 51] = [
        (Some("quality step"), "Best"),
        (Some("quality step"), "High"),
        (Some("quality step"), "Small"),
        (Some("quality step"), "Smallest"),
        (Some("quality step"), "Standard"),
        (
            None,
            "The quality step a video's picture is recorded at, or automatic for the recommended one.",
        ),
        (
            None,
            "The quality step a video's sound is recorded at, or automatic for the recommended one.",
        ),
        (None, "A free format most computers and browsers play."),
        (None, "A modern free format; older devices cannot play it."),
        (None, "About %s a minute"),
        (None, "About %s a picture"),
        (
            None,
            "As close to the original as the format allows; the largest files.",
        ),
        (None, "Automatic (recommended)"),
        (None, "Clear speech and acceptable music."),
        (None, "Enough for speech; music sounds dull."),
        (None, "Fine detail kept; larger files."),
        (None, "Finer detail for large screens; larger files."),
        (None, "Good for speech and music."),
        (
            None,
            "Good quality at a moderate size, right for most pictures.",
        ),
        (
            None,
            "Good quality at a moderate size, right for most videos.",
        ),
        (None, "Hardly any loss; the largest files."),
        (
            None,
            "Hardly told apart from the original; the largest sound.",
        ),
        (None, "Less sharp than the largest; smaller files."),
        (None, "Less smooth movement; smaller files."),
        (None, "Little work for the processor"),
        (None, "Music with every detail most ears hear."),
        (None, "No loss of detail at all; much larger files."),
        (
            None,
            "Opens everywhere; small files with a slight loss of detail.",
        ),
        (None, "Picture _Quality"),
        (None, "Picture quality"),
        (None, "Plays on every phone, computer and TV."),
        (
            None,
            "Plays on most newer devices; older ones cannot play it.",
        ),
        (None, "S_ound Quality"),
        (
            None,
            "Small files for sending; details soften when you look closely.",
        ),
        (None, "Small files that still look good on a phone."),
        (None, "Sound quality"),
        (
            None,
            "The fastest rate the size allows, up to 30 frames a second.",
        ),
        (None, "The graphics card does the work, which saves battery"),
        (
            None,
            "The largest size up to Full HD at a smooth frame rate.",
        ),
        (
            None,
            "The processor does the work: a heavy load that drains the battery faster",
        ),
        (None, "The processor does the work: a moderate load"),
        (
            None,
            "The quality step a JPEG picture is saved at, or automatic for the recommended one.",
        ),
        (None, "The sharpest picture; the largest files."),
        (None, "The smallest files; edges and skies show blocks."),
        (
            None,
            "The smallest files; fine detail and fast movement look blocky.",
        ),
        (None, "The smoothest movement; the largest files."),
        (
            None,
            "The video codec to record in where this computer records and plays it, or automatic for the best one it does.",
        ),
        (None, "Video Q_uality"),
        (None, "Video format"),
        (None, "Video quality"),
        (None, "_Video Format"),
    ];

    /// Verifies: M3.342, R9.5. Technique: scenario -- train D's real pick,
    /// reproduced on its catalogues: ours 3dd45fec5e7's `po/de.po` of the
    /// Camera, theirs the picked block's own (546a2cf1eca, on its parent
    /// 79cd5afc40e), which is the result's, ddb9b55090c's, byte for byte.
    /// Oracle: specification -- the 51 messages clarity round 15 counted
    /// lost with a reader of its own. Escape: ESC-14.
    #[test]
    fn train_d_s_pick_of_the_camera_s_german_catalogue_is_found_whole() {
        let catalogue = Catalogued {
            path: PATH.to_owned(),
            named: "the result",
            result: PICKED.to_vec(),
            sides: vec![
                (Side::Ours, Some(STACK.to_vec())),
                (Side::Theirs, Some(PICKED.to_vec())),
            ],
        };
        let (judged, findings) = judge(&catalogue, &[(TEMPLATE, CAMERA)], Some(BLESS));
        assert!(judged);
        let messages: BTreeSet<(Option<String>, String)> = findings
            .iter()
            .map(|finding| match finding {
                Finding::Lost { lost, .. } => {
                    assert_eq!(
                        (lost.sides.as_slice(), lost.held),
                        (&[Side::Ours][..], Held::Absent)
                    );
                    (lost.context.clone(), lost.identifier.clone())
                }
                other => panic!("{other}"),
            })
            .collect();
        let expected: BTreeSet<(Option<String>, String)> = LOST_AT_D
            .iter()
            .map(|(context, identifier)| (context.map(str::to_owned), (*identifier).to_owned()))
            .collect();
        assert_eq!(findings.len(), 51);
        assert_eq!(messages, expected);
        // Nor was the stack's catalogue whole the mend: it leaves empty what
        // theirs translated, and only theirs, so that the result is to hold
        // both sides' translations.
        let stack = Catalogued {
            result: STACK.to_vec(),
            ..catalogue
        };
        // The review of this block counted 64 such messages with a reader
        // of its own, each left empty in the stack's catalogue.
        let (_, findings) = judge(&stack, &[(TEMPLATE, CAMERA)], Some(BLESS));
        assert_eq!(findings.len(), 64);
        for finding in findings {
            let Finding::Lost { lost, .. } = finding else {
                panic!("{finding}");
            };
            assert_eq!(
                (lost.sides.as_slice(), lost.held),
                (&[Side::Theirs][..], Held::Unsaid)
            );
        }
    }

    /// How a catalogue holds one message.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum State {
        Absent,
        Translated,
        Fuzzy,
        Empty,
        Partial,
    }

    fn state() -> impl Strategy<Value = State> {
        prop_oneof![
            Just(State::Absent),
            Just(State::Translated),
            Just(State::Fuzzy),
            Just(State::Empty),
            Just(State::Partial),
        ]
    }

    /// The messages a generated catalogue may hold, each a key: its first
    /// bit whether it is plural, its second whether it has a context -- the
    /// two keys that differ in it alone one text in two contexts.
    const KEYS: usize = 8;

    /// The key of a message `entry` made.
    fn key_of(lost: &Lost) -> usize {
        let text: usize = lost.identifier["text ".len()..].parse().expect("a key");
        text | usize::from(lost.context.is_some()) << 1
    }

    /// The entry of the message `key` a catalogue holds in `state`, its
    /// forms said in `words` -- each catalogue its own, so that two sides
    /// translate a message differently.
    fn entry(key: usize, state: State, words: &str) -> Option<Entry> {
        let plural = key % 2 == 1;
        let translation = if state == State::Empty { "" } else { words };
        let translations = if plural {
            let last = if state == State::Partial {
                ""
            } else {
                translation
            };
            vec![translation.to_owned(), last.to_owned()]
        } else {
            vec![translation.to_owned()]
        };
        (state != State::Absent).then(|| Entry {
            context: (key & 2 == 2).then(|| "context".to_owned()),
            identifier: format!("text {}", key & !2),
            plural: plural.then(|| format!("texts {}", key & !2)),
            translations,
            fuzzy: state == State::Fuzzy,
            ..Entry::default()
        })
    }

    fn catalogue(states: &[State], words: &str) -> Catalogue {
        Catalogue {
            entries: states
                .iter()
                .enumerate()
                .filter_map(|(key, state)| entry(key, *state, words))
                .collect(),
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: M3.342. Technique: property -- generated catalogues of
        /// both sides and the result, each translating in words of its own,
        /// and a template. Oracle: invariant, computed in the test from the
        /// generated states alone: the result passes exactly when its
        /// translated set includes the sides' translated sets restricted to
        /// its template, and each message found names the sides that
        /// translated it and how the result holds it.
        #[test]
        fn the_result_passes_exactly_when_its_translations_include_the_sides(
            ours in proptest::collection::vec(state(), KEYS),
            theirs in proptest::collection::vec(state(), KEYS),
            result in proptest::collection::vec(state(), KEYS),
            templated in proptest::collection::vec(proptest::bool::ANY, KEYS),
        ) {
            // A singular message has one form, which `Partial` leaves said;
            // a plural one's second form it leaves empty.
            let translated = |states: &[State], key: usize| {
                states[key] == State::Translated
                    || (states[key] == State::Partial && key % 2 == 0)
            };
            let template = Catalogue {
                entries: (0..KEYS)
                    .filter(|key| templated[*key])
                    .filter_map(|key| entry(key, State::Empty, ""))
                    .collect(),
            };
            let expected: BTreeMap<usize, (Vec<Side>, Held)> = (0..KEYS)
                .filter(|key| templated[*key] && !translated(&result, *key))
                .filter_map(|key| {
                    let sides: Vec<Side> = [(Side::Ours, &ours), (Side::Theirs, &theirs)]
                        .into_iter()
                        .filter(|(_, states)| translated(states, key))
                        .map(|(side, _)| side)
                        .collect();
                    let held = match result[key] {
                        State::Absent => Held::Absent,
                        State::Fuzzy => Held::Fuzzy,
                        _ => Held::Unsaid,
                    };
                    (!sides.is_empty()).then_some((key, (sides, held)))
                })
                .collect();
            let [ours, theirs, result] = [(&ours, "ours"), (&theirs, "theirs"), (&result, "result")]
                .map(|(states, words)| catalogue(states, words));
            let found: BTreeMap<usize, (Vec<Side>, Held)> =
                lost(&template, &result, &[(Side::Ours, &ours), (Side::Theirs, &theirs)])
                    .into_iter()
                    .map(|lost| (key_of(&lost), (lost.sides, lost.held)))
                    .collect();
            proptest::prop_assert_eq!(found, expected);
        }
    }
}
