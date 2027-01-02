// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The picture corpus's manifest: every file by its path, its SHA-256 and
//! size, where it is fetched from, its source and the terms it comes under,
//! and what the lab uses it for (roadmap M22.685; the PDF lab's form,
//! decision 0254 section 8). The files themselves are never committed:
//! the one store of the pinned corpora fetches each from its origin and
//! keeps it only where its size and digest are the manifest's
//! (`atomos_corpora::store`, decision 0442), and every file here is pinned
//! there as [`Entry::pinned`] says.
//!
//! The manifest is four tables of the crate's `data/`, each read and
//! written by the one reader of tab-separated values (`atomos_tsv::Form`),
//! its columns declared once and in its header:
//!
//! - `terms.tsv`: as the PDF lab's, `terms`, `redistributed` (`yes` or
//!   `no`), `stated` (the URL of the terms, or `-`) and `summary`;
//! - `sources.tsv`: `source`, `terms`, `version` (the commit, release or
//!   date it is pinned at), `home`, `listing` ([`Listing`]), `purposes` (what
//!   its files are used for, [`Purpose`]) and `about`;
//! - `files.tsv`: the files a source of the listing `files` names one by
//!   one -- a photo of a collection that publishes no archive -- each
//!   `source`, `name` and `origin`, each the one its corpus row names;
//! - `corpus.tsv`: `path` (`<source>/<name>`), `sha256`, `size`, `origin`
//!   (the URL the file, or the archive holding it, is fetched from: HTTPS,
//!   or HTTP where that is all the publisher offers, since the file is held
//!   to its digest), `member` (its path inside that archive, or `-`) and
//!   `purposes`.
//!
//! The corpus table is written by the lab's survey from the other three
//! (`cargo xtask picture-corpus update`, [`crate::survey`]), never by hand.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use atomos_corpora::store::{Packing, Pinned};
use atomos_pdf_lab::manifest::{Digest, Terms};
use atomos_pdf_lab::words::{byte_count, is_https, is_name, is_origin, is_plain_path};
use atomos_tsv::{Form, Misfit, Unwritable};

/// The terms table as the crate carries it.
pub const TERMS: &str = include_str!("../data/terms.tsv");

/// The sources table as the crate carries it.
pub const SOURCES: &str = include_str!("../data/sources.tsv");

/// The table of files named one by one, as the crate carries it.
pub const FILES: &str = include_str!("../data/files.tsv");

/// The corpus table as the crate carries it.
pub const CORPUS: &str = include_str!("../data/corpus.tsv");

/// The terms table's columns, as its header declares them.
pub const TERMS_FORM: Form<4> = Form::new(["terms", "redistributed", "stated", "summary"]);

/// The sources table's columns, as its header declares them.
pub const SOURCES_FORM: Form<7> = Form::new([
    "source", "terms", "version", "home", "listing", "purposes", "about",
]);

/// The columns of the table of files named one by one, as its header
/// declares them.
pub const FILES_FORM: Form<3> = Form::new(["source", "name", "origin"]);

/// The corpus table's columns, as its header declares them.
pub const CORPUS_FORM: Form<6> =
    Form::new(["path", "sha256", "size", "origin", "member", "purposes"]);

/// What the lab uses a corpus file for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Purpose {
    /// A format's conformance set: every file decoded by every engine of
    /// its format, and a codec block's fuzz targets seeded from it.
    Conformance,
    /// The speed set: decoded, encoded and timed by every engine.
    Speed,
    /// A colour profile, or a picture that carries one.
    Colour,
}

impl Purpose {
    /// Every purpose, in the order a row writes them.
    pub const ALL: [Self; 3] = [Self::Conformance, Self::Speed, Self::Colour];

    /// The word a row writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Conformance => "conformance",
            Self::Speed => "speed",
            Self::Colour => "colour",
        }
    }

    /// The purpose `word` names.
    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|purpose| purpose.word() == word)
    }
}

/// How the survey lists a source's files: each a URL it is fetched from
/// and, inside an archive, a member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Listing {
    /// `tree <path>`: the pictures and profiles of a GitHub repository at
    /// the source's version beneath `<path>` (`.` for all of it), each
    /// fetched from the repository's raw files at that commit.
    Tree(String),
    /// `archive <url>` or `archive <url> <path>`: the pictures and
    /// profiles of a ZIP archive, or a tar archive packed with gzip, at
    /// `<url>` -- those beneath `<path>` where one is named, so that a
    /// source takes only the part of an archive its terms cover.
    Archive {
        /// The archive's URL.
        url: String,
        /// The path its members are taken beneath; none for all of them.
        beneath: Option<String>,
    },
    /// `files`: the files `files.tsv` names for the source, each fetched
    /// from its own URL.
    Files,
}

impl Listing {
    /// The listing `written` says, as a row writes it.
    #[must_use]
    pub fn read(written: &str) -> Option<Self> {
        if written == "files" {
            return Some(Self::Files);
        }
        let (kind, argument) = written.split_once(' ')?;
        match kind {
            "tree" => (argument == "." || is_plain_path(&format!("repository/{argument}")))
                .then(|| Self::Tree(argument.to_owned())),
            "archive" => {
                let (url, beneath) = match argument.split_once(' ') {
                    Some((url, path)) => (url, Some(path)),
                    None => (argument, None),
                };
                (is_origin(url)
                    && Packing::of(url).is_some()
                    && beneath.is_none_or(|path| is_plain_path(&format!("archive/{path}"))))
                .then(|| Self::Archive {
                    url: url.to_owned(),
                    beneath: beneath.map(str::to_owned),
                })
            }
            _ => None,
        }
    }
}

/// A source of corpus files, pinned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    /// Its name, the first part of each of its files' paths.
    pub name: String,
    /// The terms its files come under.
    pub terms: String,
    /// The commit, release or date it is pinned at.
    pub version: String,
    /// Its URL.
    pub home: String,
    /// How the survey lists its files.
    pub listing: Listing,
    /// What its files are used for.
    pub purposes: BTreeSet<Purpose>,
    /// What it is, in a line.
    pub about: String,
}

/// A file a source of the listing `files` names by itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    /// The source.
    pub source: String,
    /// Its name in the source, the rest of its path.
    pub name: String,
    /// The URL it is fetched from.
    pub origin: String,
}

/// A corpus file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Its path in the corpus, `<source>/<name>`.
    pub path: String,
    /// Its SHA-256.
    pub digest: Digest,
    /// Its size in bytes.
    pub size: u64,
    /// The URL it, or the archive holding it, is fetched from.
    pub origin: String,
    /// Its path inside the archive at `origin`; none where `origin` is the
    /// file itself.
    pub member: Option<String>,
    /// What it is used for.
    pub purposes: BTreeSet<Purpose>,
}

impl Entry {
    /// The file as the one store of the pinned corpora keeps it
    /// (`atomos_corpora::store`): named by its path, fetched from its
    /// origin or out of the archive there, held to its SHA-256 and size.
    #[must_use]
    pub fn pinned(&self) -> Pinned {
        Pinned {
            name: self.path.clone(),
            origin: self.origin.clone(),
            member: self.member.clone(),
            sha256: self.digest.0,
            size: self.size,
        }
    }

    /// The name of its source: its path up to the first `/`.
    #[must_use]
    pub fn source(&self) -> &str {
        self.path.split_once('/').map_or("", |(source, _)| source)
    }

    /// Its row of the corpus table, as `corpus.tsv` holds it, with its end
    /// of line, written by the table's form.
    ///
    /// # Errors
    ///
    /// [`Unwritable`] where a column of it is empty or holds a tab or a
    /// line's end.
    pub fn row(&self) -> Result<String, Unwritable> {
        let (digest, size, purposes) = (
            self.digest.to_string(),
            self.size.to_string(),
            words(&self.purposes),
        );
        let mut row = CORPUS_FORM.write([
            &self.path,
            &digest,
            &size,
            &self.origin,
            self.member.as_deref().unwrap_or("-"),
            &purposes,
        ])?;
        row.push('\n');
        Ok(row)
    }
}

/// `purposes` as a row writes them: their words, in order, apart by commas.
#[must_use]
pub fn words(purposes: &BTreeSet<Purpose>) -> String {
    purposes
        .iter()
        .map(|purpose| purpose.word())
        .collect::<Vec<_>>()
        .join(",")
}

/// Which table a line is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Table {
    /// `terms.tsv`.
    Terms,
    /// `sources.tsv`.
    Sources,
    /// `files.tsv`.
    Files,
    /// `corpus.tsv`.
    Corpus,
}

impl fmt::Display for Table {
    /// By its file's name.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Terms => "terms.tsv",
            Self::Sources => "sources.tsv",
            Self::Files => "files.tsv",
            Self::Corpus => "corpus.tsv",
        })
    }
}

/// Why the manifest does not read, at the line that says it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{table}, line {line}: {why}")]
pub struct Error {
    /// The table.
    pub table: Table,
    /// The line, counting from one.
    pub line: usize,
    /// What is wrong there.
    pub why: Why,
}

/// What is wrong with a line.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Why {
    /// A row not of its table's form.
    #[error(transparent)]
    Form(#[from] Misfit),
    /// A file whose row the table's form cannot write.
    #[error(transparent)]
    Unwritable(#[from] Unwritable),
    /// A word neither `yes` nor `no`.
    #[error("{0:?} is neither yes nor no")]
    YesNo(String),
    /// A corpus file of a source listed by `files` that files.tsv does not
    /// name, or names with another origin.
    #[error("{0:?} is not a file files.tsv names with that origin")]
    NotNamed(String),
    /// A name of a source given twice, or a path.
    #[error("{0:?} is given twice")]
    Twice(String),
    /// A name that is not one word of lower-case letters, digits, hyphens
    /// and full stops.
    #[error("{0:?} is not a name: lower-case letters, digits, hyphens and full stops")]
    Name(String),
    /// A URL that is not HTTPS, or for an origin not HTTP either.
    #[error("{0:?} is not an HTTPS URL, nor for a file's origin an HTTP one")]
    Url(String),
    /// A listing the survey does not know.
    #[error("{0:?} is no listing: tree <path>, archive <url> or files")]
    Listing(String),
    /// Terms a source names that the terms table does not have.
    #[error("the terms {0:?} are not in terms.tsv")]
    UnknownTerms(String),
    /// A path, or a named file, whose source is not in the sources table.
    #[error("{0:?} names no source of sources.tsv")]
    UnknownSource(String),
    /// A file named by itself for a source whose listing is not `files`.
    #[error("{0:?} is named in files.tsv, but its source is not listed by files")]
    NotListedByFiles(String),
    /// A path with an empty part, a `.` or `..`, a backslash or a control
    /// character.
    #[error("the path {0:?} is not a plain relative path of two parts or more")]
    Path(String),
    /// A digest that is not 64 lower-case hexadecimal digits.
    #[error("{0:?} is not a SHA-256 in 64 lower-case hexadecimal digits")]
    Digest(String),
    /// A size that is not a number of bytes above nought.
    #[error("{0:?} is not a size in bytes above nought")]
    Size(String),
    /// A purpose the manifest does not know, or none.
    #[error("{0:?} is not a list of the purposes conformance, speed and colour")]
    Purposes(String),
    /// Terms no source names, or a source with no file.
    #[error("{0:?} is named by nothing")]
    Unused(String),
    /// A member of an archive whose URL names no packing the lab reads.
    #[error("{0:?} is no archive the lab reads: a .zip, .tar.gz or .tgz")]
    Packing(String),
}

/// The purposes `written` lists, each once, separated by commas.
fn purposes(written: &str) -> Result<BTreeSet<Purpose>, Why> {
    written
        .split(',')
        .map(Purpose::named)
        .collect::<Option<BTreeSet<Purpose>>>()
        .filter(|purposes| purposes.len() == written.split(',').count())
        .ok_or_else(|| Why::Purposes(written.to_owned()))
}

/// The error of a line of `table` that is no row of its form.
fn refused(table: Table) -> impl Fn(atomos_tsv::Refused) -> Error {
    move |refused| Error {
        table,
        line: refused.line,
        why: refused.misfit.into(),
    }
}

/// The four tables read and held to each other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    terms: BTreeMap<String, Terms>,
    /// In the table's order, which is the survey's.
    sources: Vec<Source>,
    named: Vec<Named>,
    entries: Vec<Entry>,
}

impl Manifest {
    /// The manifest the crate carries.
    ///
    /// # Errors
    ///
    /// As [`Manifest::read`]; a test holds that it reads.
    pub fn pinned() -> Result<Self, Error> {
        Self::read(TERMS, SOURCES, FILES, CORPUS)
    }

    /// The manifest of the four tables, held to each other: every source's
    /// terms in the terms table, every named file's source one listed by
    /// `files`, every path's first part a source, every file of a source
    /// listed by `files` one files.tsv names, no name and no path twice,
    /// and every term and every source named by something.
    ///
    /// # Errors
    ///
    /// [`Error`] at the first line that does not read or does not hold.
    pub fn read(terms: &str, sources: &str, files: &str, corpus: &str) -> Result<Self, Error> {
        let mut manifest = Self::read_sources(terms, sources, files)?;
        let mut paths = BTreeSet::new();
        let mut after = 1;
        for fields in CORPUS_FORM.rows(corpus) {
            let fields = fields.map_err(refused(Table::Corpus))?;
            let at = |why| Error {
                table: Table::Corpus,
                line: fields.line,
                why,
            };
            let entry = manifest.corpus_row(fields.values).map_err(at)?;
            if !paths.insert(entry.path.clone()) {
                return Err(at(Why::Twice(entry.path)));
            }
            manifest.entries.push(entry);
            after = fields.line + 1;
        }
        let named: BTreeSet<&str> = manifest.entries.iter().map(Entry::source).collect();
        if let Some(source) = manifest
            .sources
            .iter()
            .find(|source| !named.contains(source.name.as_str()))
        {
            return Err(Error {
                table: Table::Corpus,
                line: after,
                why: Why::Unused(source.name.clone()),
            });
        }
        Ok(manifest)
    }

    /// The terms, sources and named files alone, held to each other as
    /// [`Manifest::read`] holds them, with no corpus file: what the survey
    /// lists the files from.
    ///
    /// # Errors
    ///
    /// [`Error`] at the first line of any of the three that does not read
    /// or does not hold. Terms no source names are refused at the line
    /// after the sources table's last row.
    pub fn read_sources(terms: &str, sources: &str, files: &str) -> Result<Self, Error> {
        let mut manifest = Self {
            terms: BTreeMap::new(),
            sources: Vec::new(),
            named: Vec::new(),
            entries: Vec::new(),
        };
        for fields in TERMS_FORM.rows(terms) {
            let fields = fields.map_err(refused(Table::Terms))?;
            let read = manifest.terms_row(fields.values).map_err(|why| Error {
                table: Table::Terms,
                line: fields.line,
                why,
            })?;
            manifest.terms.insert(read.name.clone(), read);
        }
        let mut after = 1;
        for fields in SOURCES_FORM.rows(sources) {
            let fields = fields.map_err(refused(Table::Sources))?;
            let read = manifest.source_row(fields.values).map_err(|why| Error {
                table: Table::Sources,
                line: fields.line,
                why,
            })?;
            manifest.sources.push(read);
            after = fields.line + 1;
        }
        let used: BTreeSet<&str> = manifest
            .sources
            .iter()
            .map(|source| source.terms.as_str())
            .collect();
        if let Some(terms) = manifest
            .terms
            .keys()
            .find(|terms| !used.contains(terms.as_str()))
        {
            return Err(Error {
                table: Table::Sources,
                line: after,
                why: Why::Unused(terms.clone()),
            });
        }
        let mut names = BTreeSet::new();
        for fields in FILES_FORM.rows(files) {
            let fields = fields.map_err(refused(Table::Files))?;
            let at = |why| Error {
                table: Table::Files,
                line: fields.line,
                why,
            };
            let read = manifest.files_row(fields.values).map_err(at)?;
            if !names.insert((read.source.clone(), read.name.clone())) {
                return Err(at(Why::Twice(format!("{}/{}", read.source, read.name))));
            }
            manifest.named.push(read);
        }
        Ok(manifest)
    }

    /// A row of the terms table.
    fn terms_row(&self, values: [&str; 4]) -> Result<Terms, Why> {
        let [name, redistributed, stated, summary] = values;
        if !is_name(name) {
            return Err(Why::Name(name.to_owned()));
        }
        if self.terms.contains_key(name) {
            return Err(Why::Twice(name.to_owned()));
        }
        let redistributed = match redistributed {
            "yes" => true,
            "no" => false,
            other => return Err(Why::YesNo(other.to_owned())),
        };
        let stated = match stated {
            "-" => None,
            url if is_https(url) => Some(url.to_owned()),
            other => return Err(Why::Url(other.to_owned())),
        };
        Ok(Terms {
            name: name.to_owned(),
            redistributed,
            stated,
            summary: summary.to_owned(),
        })
    }

    /// A row of the sources table.
    fn source_row(&self, values: [&str; 7]) -> Result<Source, Why> {
        let [name, terms, version, home, listing, written_purposes, about] = values;
        if !is_name(name) {
            return Err(Why::Name(name.to_owned()));
        }
        if self.source(name).is_some() {
            return Err(Why::Twice(name.to_owned()));
        }
        if !self.terms.contains_key(terms) {
            return Err(Why::UnknownTerms(terms.to_owned()));
        }
        if !is_https(home) {
            return Err(Why::Url(home.to_owned()));
        }
        let listing = Listing::read(listing).ok_or_else(|| Why::Listing(listing.to_owned()))?;
        Ok(Source {
            name: name.to_owned(),
            terms: terms.to_owned(),
            version: version.to_owned(),
            home: home.to_owned(),
            listing,
            purposes: purposes(written_purposes)?,
            about: about.to_owned(),
        })
    }

    /// A row of the table of files named one by one.
    fn files_row(&self, values: [&str; 3]) -> Result<Named, Why> {
        let [source_name, name, origin] = values;
        let source = self
            .source(source_name)
            .ok_or_else(|| Why::UnknownSource(source_name.to_owned()))?;
        if source.listing != Listing::Files {
            return Err(Why::NotListedByFiles(source_name.to_owned()));
        }
        if !is_plain_path(&format!("{source_name}/{name}")) {
            return Err(Why::Path(name.to_owned()));
        }
        if !is_origin(origin) {
            return Err(Why::Url(origin.to_owned()));
        }
        Ok(Named {
            source: source_name.to_owned(),
            name: name.to_owned(),
            origin: origin.to_owned(),
        })
    }

    /// A row of the corpus table.
    fn corpus_row(&self, values: [&str; 6]) -> Result<Entry, Why> {
        let [path, sha256, size, origin, member, written_purposes] = values;
        if !is_plain_path(path) {
            return Err(Why::Path(path.to_owned()));
        }
        let (source_name, name) = path.split_once('/').unwrap_or((path, ""));
        let source = self
            .source(source_name)
            .ok_or_else(|| Why::UnknownSource(path.to_owned()))?;
        if source.listing == Listing::Files
            && !self
                .named(source_name)
                .any(|named| named.name == name && named.origin == origin)
        {
            return Err(Why::NotNamed(path.to_owned()));
        }
        let digest = Digest::read(sha256).ok_or_else(|| Why::Digest(sha256.to_owned()))?;
        let size = byte_count(size).ok_or_else(|| Why::Size(size.to_owned()))?;
        if !is_origin(origin) {
            return Err(Why::Url(origin.to_owned()));
        }
        let member = match member {
            "-" => None,
            member if is_plain_path(&format!("archive/{member}")) => Some(member.to_owned()),
            other => return Err(Why::Path(other.to_owned())),
        };
        if member.is_some() && Packing::of(origin).is_none() {
            return Err(Why::Packing(origin.to_owned()));
        }
        Ok(Entry {
            path: path.to_owned(),
            digest,
            size,
            origin: origin.to_owned(),
            member,
            purposes: purposes(written_purposes)?,
        })
    }

    /// Whether `entry` is a file the corpus table can hold, its row
    /// written and read back through the table's form as its reader reads
    /// it: what the survey asks of a file before it writes it.
    ///
    /// # Errors
    ///
    /// The [`Why`] its row would be refused for.
    pub fn admits(&self, entry: &Entry) -> Result<(), Why> {
        let row = entry.row()?;
        let values = CORPUS_FORM.row(row.trim_end_matches('\n'))?;
        self.corpus_row(values).map(drop)
    }

    /// Every file, in the table's order.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The file at `path`.
    #[must_use]
    pub fn entry(&self, path: &str) -> Option<&Entry> {
        self.entries.iter().find(|entry| entry.path == path)
    }

    /// The source `name`.
    #[must_use]
    pub fn source(&self, name: &str) -> Option<&Source> {
        self.sources.iter().find(|source| source.name == name)
    }

    /// Every source, in the table's order.
    pub fn sources(&self) -> impl Iterator<Item = &Source> {
        self.sources.iter()
    }

    /// The files `source` names one by one, in the table's order.
    pub fn named(&self, source: &str) -> impl Iterator<Item = &Named> {
        self.named
            .iter()
            .filter(move |named| named.source == source)
    }

    /// The terms `entry` comes under.
    #[must_use]
    pub fn terms_of(&self, entry: &Entry) -> Option<&Terms> {
        self.source(entry.source())
            .and_then(|source| self.terms.get(&source.terms))
    }

    /// Every file used for `purpose`.
    pub fn used_for(&self, purpose: Purpose) -> impl Iterator<Item = &Entry> {
        self.entries
            .iter()
            .filter(move |entry| entry.purposes.contains(&purpose))
    }
}
