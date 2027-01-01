// SPDX-License-Identifier: Apache-2.0

//! `WHENCE`, linux-firmware's own description of its files: every file it
//! distributes (`File:`, `RawFile:`), every link `copy-firmware.sh` makes
//! beside them (`Link:`), and the licence each is under (`Licence:` with
//! its `SPDX-License-Identifier:`), read whole by [`read`] into a
//! [`Catalogue`].
//!
//! The format is the release's own: lines of `Key: value`, stanzas apart
//! by a line of dashes, and everything else free text a person reads.
//! What this reader takes is what the release's two tools take, read at
//! the tag 20261124: `copy-firmware.sh`'s `File:`, `RawFile:` and `Link:`
//! (a value quoted or its spaces escaped, a link's target relative to the
//! link's directory), and `check_whence.py`'s licence texts (`Licen[cs]e:
//! ... See <names> for details`, each name under `LICENSES/`, or one word
//! naming its text alone). A licence closes the files and links written
//! before it in its stanza: a stanza of two licences gives each its own
//! files (`ath9k_htc`'s). An `SPDX-License-Identifier:` beside it says the
//! same licence in SPDX's words ([`Expression`]); a licence without one is
//! read as no known licence, never as a free one.
//!
//! It refuses at least what `check_whence.py` refuses of a `WHENCE` alone
//! (CONTRIBUTING §5d rule 17): a file listed as a directory, a file or a
//! link listed twice, and a link whose target is a link. And what a path
//! that is laid into an image must not be: absolute, empty, with a `.` or
//! a `..` of its own, a link that leaves the tree or names nothing listed,
//! and a file or a link no licence closes.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use atomos_kernel_modules::Name;

/// The file's name, at the top of the release's tree.
pub const FILE: &str = "WHENCE";

/// Where the release keeps the texts its licences name.
pub const LICENCE_TEXTS: &str = "LICENSES/";

/// The prefix of a licence SPDX's list does not name: a vendor's own
/// terms, which `WHENCE` names `LicenseRef-<its text>`.
const OWN_TERMS: &str = "LicenseRef-";

/// What separates a link's name from its target.
const ARROW: &str = "->";

/// Every file and link linux-firmware's `WHENCE` lists, each with its
/// licence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Catalogue {
    entries: BTreeMap<String, Entry>,
    licences: Vec<Licence>,
    driven: BTreeMap<Name, BTreeSet<String>>,
}

/// One path `WHENCE` lists: a file or a link, and the licence it is
/// under, which its catalogue answers ([`Catalogue::licence`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    kind: Kind,
    licence: usize,
}

impl Entry {
    /// A file or a link.
    #[must_use]
    pub fn kind(&self) -> &Kind {
        &self.kind
    }
}

/// What a path `WHENCE` lists is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// A file of the release: `File:`, or `RawFile:`, which
    /// `copy-firmware.sh` copies uncompressed where it compresses the rest.
    /// atomos lays every file as the release holds it, uncompressed, so the
    /// two are one to it.
    File,
    /// A link `copy-firmware.sh` makes: its target as written, relative to
    /// the link's directory, and the path that names below the tree.
    Link {
        /// The target as `WHENCE` writes it.
        written: String,
        /// The path it names, below the tree: a file or a directory.
        target: String,
    },
}

/// A licence `WHENCE` states for the files and links before it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Licence {
    /// Its `Licence:` line's words, as written.
    pub said: String,
    /// The texts it names, each its path in the release
    /// (`LICENSES/LICENCE.iwlwifi_firmware`).
    pub texts: Vec<String>,
    /// Its `SPDX-License-Identifier:`, where it has one.
    pub expression: Option<Expression>,
}

/// An SPDX licence expression of the forms `WHENCE` writes: identifiers
/// joined by `OR` and `AND`, `AND` binding tighter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expression {
    alternatives: Vec<Vec<String>>,
}

impl Expression {
    /// The expression `text`.
    ///
    /// # Errors
    ///
    /// [`Malformed`] for a form `WHENCE` does not write -- parentheses,
    /// `WITH`, an operator without an identifier on each side -- or an
    /// identifier of characters neither SPDX's nor `WHENCE`'s own names
    /// (`LicenseRef-LICENCE.atheros_firmware`, an underscore SPDX's
    /// `idstring` does not have) are made of.
    pub fn read(text: &str) -> Result<Self, Malformed> {
        let unread = || Malformed::Expression(text.to_owned());
        let mut alternatives = Vec::new();
        for alternative in text.trim().split(" OR ") {
            let mut all = Vec::new();
            for identifier in alternative.split(" AND ") {
                let identifier = identifier.trim();
                let fits = !identifier.is_empty()
                    && identifier != "OR"
                    && identifier != "AND"
                    && identifier
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+' | '_'));
                if !fits {
                    return Err(unread());
                }
                all.push(identifier.to_owned());
            }
            alternatives.push(all);
        }
        Ok(Self { alternatives })
    }

    /// Both `self` and `other`: an alternative of each, every pair of
    /// them, as SPDX distributes an `AND` over an `OR`.
    #[must_use]
    pub fn and(&self, other: &Self) -> Self {
        let alternatives = self
            .alternatives
            .iter()
            .flat_map(|one| {
                other.alternatives.iter().map(move |another| {
                    let mut both = one.clone();
                    both.extend(another.iter().cloned());
                    both
                })
            })
            .collect();
        Self { alternatives }
    }

    /// Whether the files it covers may be had under free terms: one of
    /// its alternatives is made of identifiers of [`FREE`] alone. What
    /// decides the project's consent for a file of firmware (decision 0118
    /// as amended: "each file is proprietary by its licence").
    ///
    /// # Errors
    ///
    /// [`NotFree::Proprietary`] where every alternative holds a vendor's
    /// own terms (`LicenseRef-`, in any case): known not to be free. And
    /// [`NotFree::Unknown`] where an alternative holds none, and an
    /// identifier [`FREE`] does not name -- `NOASSERTION`, `NONE`, one the
    /// list does not know: not known to be free, never taken for free.
    pub fn free(&self) -> Result<(), NotFree> {
        let mut proprietary = BTreeSet::new();
        let mut unknown = BTreeSet::new();
        for all in &self.alternatives {
            let unfree: Vec<&String> = all
                .iter()
                .filter(|identifier| !FREE.contains(&identifier.as_str()))
                .collect();
            let own = unfree.iter().find(|identifier| {
                identifier
                    .get(..OWN_TERMS.len())
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case(OWN_TERMS))
            });
            match (unfree.first(), own) {
                (None, _) => return Ok(()),
                (_, Some(own)) => proprietary.insert((*own).clone()),
                (Some(first), None) => unknown.insert((*first).clone()),
            };
        }
        let expression = self.to_string();
        if unknown.is_empty() {
            Err(NotFree::Proprietary {
                expression,
                identifiers: proprietary.into_iter().collect(),
            })
        } else {
            Err(NotFree::Unknown {
                expression,
                identifiers: unknown.into_iter().collect(),
            })
        }
    }
}

impl fmt::Display for Expression {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let alternatives: Vec<String> = self
            .alternatives
            .iter()
            .map(|all| all.join(" AND "))
            .collect();
        formatter.write_str(&alternatives.join(" OR "))
    }
}

impl Licence {
    /// Whether it is free: an SPDX expression [`Expression::free`] says
    /// is.
    ///
    /// # Errors
    ///
    /// As [`Expression::free`]; and [`NotFree::Unlicensed`] for a licence
    /// with no expression, its vendor's text alone.
    pub fn free(&self) -> Result<(), NotFree> {
        self.expression
            .as_ref()
            .map_or(Err(NotFree::Unlicensed), Expression::free)
    }
}

/// The SPDX identifiers whose terms are free: the free software licences
/// linux-firmware's `WHENCE` 20261124 names, each on the Free Software
/// Foundation's list of free licences. An identifier not here -- a
/// vendor's own terms, `NOASSERTION`, `NONE`, any other -- is free of
/// nothing until it is added here, by its own review.
pub const FREE: [&str; 10] = [
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "BSD-4-Clause",
    "GPL-2.0-only",
    "GPL-2.0-or-later",
    "GPL-3.0-only",
    "ISC",
    "MIT",
    "MPL-1.1",
];

atomos_error::error! {
    /// Why a licence is not free (decision 0118): known not to be, a file the
    /// consent withholds; or not known to be, which refuses the build, as
    /// nobody can say whether a project that takes nothing proprietary may
    /// take it.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum NotFree {
        /// Every alternative holds a vendor's own terms.
        #[error("{expression} is no free licence: {} its vendor's own terms", identifiers.join(", "))]
        Proprietary {
            /// The expression, as read.
            expression: String,
            /// Of each alternative, a vendor's terms it holds.
            identifiers: Vec<String>,
        },
        /// An alternative holds an identifier [`FREE`] does not name, and no
        /// vendor's terms: `NOASSERTION`, `NONE`, or one atomos does not know.
        #[error(
            "{expression} is not known to be free: {} is none of the free licences atomos knows",
            identifiers.join(", ")
        )]
        Unknown {
            /// The expression, as read.
            expression: String,
            /// The identifiers not known.
            identifiers: Vec<String>,
        },
        /// No SPDX expression, its `Licence:` line alone: a vendor's text
        /// (`Redistributable. See LICENSE.awinic for details.`), its own terms.
        #[error("no SPDX expression, its vendor's text alone: its vendor's own terms")]
        Unlicensed,
        /// An expression that does not read as one.
        #[error("{expression:?} is no SPDX expression atomos reads, so it is not known to be free")]
        Unreadable {
            /// The text, as written.
            expression: String,
        },
    }
}

impl NotFree {
    /// Whether it is known not to be free -- a vendor's own terms -- and so
    /// withheld by a consent that takes nothing proprietary, where what is
    /// not known to be free refuses the build.
    #[must_use]
    pub fn known(&self) -> bool {
        matches!(self, Self::Proprietary { .. } | Self::Unlicensed)
    }
}

impl Catalogue {
    /// What `WHENCE` lists at `path`, a path below the tree.
    #[must_use]
    pub fn entry(&self, path: &str) -> Option<&Entry> {
        self.entries.get(path)
    }

    /// Every path it lists, in order, with what it is.
    pub fn entries(&self) -> impl Iterator<Item = (&str, &Entry)> {
        self.entries
            .iter()
            .map(|(path, entry)| (path.as_str(), entry))
    }

    /// The licence an entry of this catalogue is under; none for an
    /// entry of another.
    #[must_use]
    pub fn licence(&self, entry: &Entry) -> Option<&Licence> {
        self.licences.get(entry.licence)
    }

    /// Every file and link of the stanzas whose `Driver:` names the module
    /// `module`, in order: what its release keeps for it, as the stanza's
    /// first word names the kernel's module (`iwlwifi`, `btusb`), compared
    /// as kmod compares a module's name.
    pub fn driven<'a>(&'a self, module: &Name) -> impl Iterator<Item = &'a str> + 'a {
        self.driven
            .get(module)
            .into_iter()
            .flatten()
            .map(String::as_str)
    }

    /// Every path it lists below the directory `directory` (no slash at
    /// its end), files and links, in order, each relative to `directory`:
    /// what a link to that directory reaches.
    pub fn below<'a>(&'a self, directory: &str) -> impl Iterator<Item = &'a str> + 'a {
        let start = format!("{directory}/");
        let length = start.len();
        self.entries
            .range(start.clone()..)
            .take_while(move |(path, _)| path.starts_with(&start))
            .map(move |(path, _)| &path[length..])
    }

    /// Whether `path` is a directory of what it lists: no path of its own,
    /// and some path below it.
    #[must_use]
    pub fn is_directory(&self, path: &str) -> bool {
        !self.entries.contains_key(path) && self.below(path).next().is_some()
    }
}

atomos_error::error! {
    /// Why a `WHENCE` is refused: what, and on which line.
    #[error("WHENCE, line {line}: {problem}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Error {
        /// The line, from 1.
        pub line: usize,
        /// What is wrong there.
        pub problem: Malformed,
    }
}

atomos_error::error! {
    /// What a line of `WHENCE` is not.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// A file listed as a directory (`check_whence.py`).
        #[error("{0} is listed as a file and names a directory")]
        Directory(String),
        /// A path listed twice, as a file or a link (`check_whence.py`).
        #[error("{0} is listed twice")]
        Twice(String),
        /// A link whose target is a link (`check_whence.py`).
        #[error("the link {link} names {target}, which is a link itself")]
        Chained {
            /// The link.
            link: String,
            /// Its target, a link.
            target: String,
        },
        /// A link whose target names nothing listed: no file, and no
        /// directory of one.
        #[error("the link {link} names {target}, which no file or directory of the list is")]
        Dangling {
            /// The link.
            link: String,
            /// What it names.
            target: String,
        },
        /// A link whose target leaves the tree.
        #[error("the link {link} names {written}, which leaves the firmware's tree")]
        Escapes {
            /// The link.
            link: String,
            /// Its target, as written.
            written: String,
        },
        /// A path that is no relative path of the tree's own.
        #[error(
            "{0:?} is no path below the firmware's tree: empty, absolute, or with an empty, a `.` or \
             a `..` part, or a character no file name of it has"
        )]
        Path(String),
        /// A link without its arrow.
        #[error("{0:?} is a link without `->` between its name and its target")]
        Arrowless(String),
        /// Files or links that no licence closes before their stanza ends.
        #[error("{0} is listed with no licence after it in its stanza")]
        Unlicensed(String),
        /// A second licence line for the same files.
        #[error("a second licence for the files before it: {0}")]
        Relicensed(String),
        /// An SPDX expression of a form `WHENCE` does not write.
        #[error("{0:?} is no SPDX expression of the forms WHENCE writes")]
        Expression(String),
        /// Nothing listed at all.
        #[error("no file is listed")]
        Empty,
    }
}

/// What a line of `WHENCE` is to the reader.
enum Line<'a> {
    /// A stanza's end.
    Separator,
    /// `File:` or `RawFile:`.
    File(&'a str),
    /// `Link:`.
    Link(&'a str),
    /// `Licence:` or `License:`.
    Licence(&'a str),
    /// `SPDX-License-Identifier:`.
    Spdx(&'a str),
    /// `Driver:`: the module, where its first word is one, and words for a
    /// person after ` - `.
    Driver(&'a str),
    /// Anything else: a version, words for a person.
    Other,
}

/// What `line` is.
fn line_of(line: &str) -> Line<'_> {
    if !line.is_empty() && line.bytes().all(|byte| byte == b'-') && line.len() >= 10 {
        return Line::Separator;
    }
    let Some((key, value)) = line.split_once(':') else {
        return Line::Other;
    };
    let value = value.trim();
    match key {
        "File" | "RawFile" => Line::File(value),
        "Link" => Line::Link(value),
        "Licence" | "License" => Line::Licence(value),
        "SPDX-License-Identifier" => Line::Spdx(value),
        "Driver" => Line::Driver(value),
        _ => Line::Other,
    }
}

/// A path as `copy-firmware.sh` reads it: its quotes taken away, an
/// escaped space a space.
fn unquoted(written: &str) -> String {
    written.trim().replace("\\ ", " ").replace('"', "")
}

/// Whether `path` is a relative path of the tree's own: parts neither
/// empty nor `.` nor `..`, of no control character or backslash. What a
/// path `WHENCE` names is held to, and a member of the release's tar.
#[must_use]
pub fn below_the_tree(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && path
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
        && !path.chars().any(|c| c.is_control() || c == '\\')
}

/// The texts a `Licence:` line names, as `check_whence.py` reads them
/// (`Licen[cs]e: (?:.*\bSee (.*) for details\.?|(\S*))`): the names
/// between the last "See" and a "for details" that ends the line, apart by
/// commas and "and", each under [`LICENCE_TEXTS`]; or the line's one word,
/// where it is the whole line and no word of an unknown or a merely
/// distributable licence.
fn texts_of(said: &str) -> Vec<String> {
    let body = said.strip_suffix('.').unwrap_or(said);
    if let Some(before) = body.strip_suffix(" for details")
        && let Some(at) = before.rfind("See ")
        && (at == 0 || !word_byte(before.as_bytes()[at - 1]))
    {
        return before[at + 4..]
            .split(", ")
            .flat_map(|part| part.split(" and "))
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(|name| format!("{LICENCE_TEXTS}{name}"))
            .collect();
    }
    let lower = said.to_ascii_lowercase();
    if !said.is_empty()
        && !said.contains(char::is_whitespace)
        && !lower.contains("unknown")
        && !lower.contains("distributable")
    {
        return vec![format!("{LICENCE_TEXTS}{said}")];
    }
    Vec::new()
}

/// Whether `byte` is one of a word, as a regular expression's `\b` reads
/// one.
fn word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// The path `written`, a link's target relative to the directory of the
/// link at `link`, names below the tree, if it stays within it.
#[must_use]
pub fn resolved(link: &str, written: &str) -> Option<String> {
    let mut parts: Vec<&str> = link.split('/').collect();
    parts.pop();
    for part in written.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            part => parts.push(part),
        }
    }
    let path = parts.join("/");
    below_the_tree(&path).then_some(path)
}

/// The reader's state within one stanza: what waits for a licence, and
/// the licence the last line closed, which an expression may still join.
#[derive(Default)]
struct Stanza {
    waiting: Vec<(usize, String)>,
    closed: Option<usize>,
    drivers: BTreeSet<Name>,
    listed: Vec<String>,
}

/// The modules a `Driver:` line names: the words before ` - `, one
/// module, or several apart by `/` as `BFA/BNA` and
/// `usbdux/usbduxfast/usbduxsigma` write them -- none where they are no
/// module's name (a sentence, an empty value).
fn modules_of(value: &str) -> Vec<Name> {
    let named = value.split(" - ").next().unwrap_or(value).trim();
    if named.is_empty() || named.contains(char::is_whitespace) {
        return Vec::new();
    }
    named
        .split('/')
        .filter(|part| !part.is_empty())
        .map(|part| Name::new(&part.to_lowercase()))
        .collect()
}

/// A `File:` or `RawFile:` line's path, where the tree may hold it.
fn file_of(written: &str) -> Result<(String, Kind), Malformed> {
    let path = unquoted(written);
    if path.ends_with('/') {
        return Err(Malformed::Directory(path));
    }
    if !below_the_tree(&path) {
        return Err(Malformed::Path(path));
    }
    Ok((path, Kind::File))
}

/// A `Link:` line's name and what it points at, resolved within the tree.
fn link_of(value: &str) -> Result<(String, Kind), Malformed> {
    let (name, written) = value
        .split_once(ARROW)
        .ok_or_else(|| Malformed::Arrowless(value.to_owned()))?;
    let (name, written) = (unquoted(name), unquoted(written));
    if !below_the_tree(&name) || written.is_empty() || written.starts_with('/') {
        return Err(Malformed::Path(format!("{name} -> {written}")));
    }
    let target = resolved(&name, &written).ok_or_else(|| Malformed::Escapes {
        link: name.clone(),
        written: written.clone(),
    })?;
    Ok((name, Kind::Link { written, target }))
}

/// A path a stanza lists, a file or a link at line `number`: in the
/// catalogue, and waiting for its licence -- once in the whole file.
fn list(
    (entries, lines_of): (&mut BTreeMap<String, Entry>, &mut BTreeMap<String, usize>),
    stanza: &mut Stanza,
    number: usize,
    (path, kind): (String, Kind),
) -> Result<(), Malformed> {
    if lines_of.insert(path.clone(), number).is_some() {
        return Err(Malformed::Twice(path));
    }
    entries.insert(
        path.clone(),
        Entry {
            kind,
            licence: usize::MAX,
        },
    );
    stanza.waiting.push((number, path.clone()));
    stanza.listed.push(path);
    stanza.closed = None;
    Ok(())
}

/// `WHENCE`'s text, read whole.
///
/// # Errors
///
/// [`Error`], at the first line that is not of its form.
pub fn read(text: &str) -> Result<Catalogue, Error> {
    let mut entries: BTreeMap<String, Entry> = BTreeMap::new();
    let mut lines_of: BTreeMap<String, usize> = BTreeMap::new();
    let mut licences: Vec<Licence> = Vec::new();
    let mut driven: BTreeMap<Name, BTreeSet<String>> = BTreeMap::new();
    let mut stanza = Stanza::default();
    let mut last = 0;
    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        last = number;
        let refused = |problem| Error {
            line: number,
            problem,
        };
        match line_of(line) {
            Line::Separator => {
                if let Some((_, path)) = stanza.waiting.first() {
                    return Err(refused(Malformed::Unlicensed(path.clone())));
                }
                drive(&mut driven, std::mem::take(&mut stanza));
            }
            Line::File(path) => {
                let listed = file_of(path).map_err(refused)?;
                list((&mut entries, &mut lines_of), &mut stanza, number, listed)
                    .map_err(refused)?;
            }
            Line::Link(value) => {
                let listed = link_of(value).map_err(refused)?;
                list((&mut entries, &mut lines_of), &mut stanza, number, listed)
                    .map_err(refused)?;
            }
            Line::Driver(value) => {
                stanza.drivers.extend(modules_of(value));
            }
            Line::Licence(said) => {
                if stanza.waiting.is_empty() {
                    // A second licence line for files already closed, or a
                    // licence before any file: the first is the case
                    // `WHENCE` never writes, the second words for a person.
                    if let Some(closed) = stanza.closed {
                        return Err(refused(Malformed::Relicensed(format!(
                            "{said} after {}",
                            licences[closed].said
                        ))));
                    }
                    continue;
                }
                licences.push(Licence {
                    said: said.to_owned(),
                    texts: texts_of(said),
                    expression: None,
                });
                let index = licences.len() - 1;
                close(&mut entries, &mut stanza, index);
            }
            Line::Spdx(value) => {
                let expression = Expression::read(value).map_err(refused)?;
                if !stanza.waiting.is_empty() {
                    licences.push(Licence {
                        said: String::new(),
                        texts: Vec::new(),
                        expression: Some(expression),
                    });
                    let index = licences.len() - 1;
                    close(&mut entries, &mut stanza, index);
                } else if let Some(closed) = stanza.closed {
                    // A second identifier for the same files: both apply
                    // (`ib_qib`'s, its vendor's terms beside the
                    // kernel's), so the files are free only where both are.
                    let licence = &mut licences[closed];
                    licence.expression = Some(match licence.expression.take() {
                        Some(earlier) => earlier.and(&expression),
                        None => expression,
                    });
                }
            }
            Line::Other => {}
        }
    }
    if let Some((_, path)) = stanza.waiting.first() {
        return Err(Error {
            line: last,
            problem: Malformed::Unlicensed(path.clone()),
        });
    }
    if entries.is_empty() {
        return Err(Error {
            line: last,
            problem: Malformed::Empty,
        });
    }
    drive(&mut driven, stanza);
    links_hold(&entries, &lines_of)?;
    Ok(Catalogue {
        entries,
        licences,
        driven,
    })
}

/// What a finished stanza lists, kept for each module its `Driver:` lines
/// name.
fn drive(driven: &mut BTreeMap<Name, BTreeSet<String>>, stanza: Stanza) {
    for module in stanza.drivers {
        driven
            .entry(module)
            .or_default()
            .extend(stanza.listed.iter().cloned());
    }
}

/// Give the licence at `index` to everything `stanza` holds waiting.
fn close(entries: &mut BTreeMap<String, Entry>, stanza: &mut Stanza, index: usize) {
    for (_, path) in stanza.waiting.drain(..) {
        entries
            .entry(path)
            .and_modify(|entry| entry.licence = index);
    }
    stanza.closed = Some(index);
}

/// Every link names a file or a directory of files the list holds, and no
/// link: `check_whence.py`'s two checks of a link, the second against the
/// list rather than a checkout.
fn links_hold(
    entries: &BTreeMap<String, Entry>,
    lines_of: &BTreeMap<String, usize>,
) -> Result<(), Error> {
    let directories: BTreeSet<&str> = entries
        .iter()
        .filter(|(_, entry)| entry.kind == Kind::File)
        .flat_map(|(path, _)| path.match_indices('/').map(move |(at, _)| &path[..at]))
        .collect();
    for (link, entry) in entries {
        let Kind::Link { target, .. } = &entry.kind else {
            continue;
        };
        let line = lines_of.get(link).copied().unwrap_or_default();
        let refused = |problem| Error { line, problem };
        match entries.get(target) {
            Some(Entry {
                kind: Kind::Link { .. },
                ..
            }) => {
                return Err(refused(Malformed::Chained {
                    link: link.clone(),
                    target: target.clone(),
                }));
            }
            Some(_) => {}
            None if directories.contains(target.as_str()) => {}
            None => {
                return Err(refused(Malformed::Dangling {
                    link: link.clone(),
                    target: target.clone(),
                }));
            }
        }
    }
    Ok(())
}
