// SPDX-License-Identifier: Apache-2.0

//! The corpus manifest: every file of the PDF engine's corpora by its
//! path, its SHA-256 and size, where it is fetched from, its source and
//! the terms it comes under, and the gates that use it (decision 0254
//! section 8, roadmap M22.193). The files themselves are never committed:
//! the store fetches each from its origin and keeps it only where its size
//! and digest are the manifest's ([`crate::store`]).
//!
//! The manifest is three tables of the crate's `data/`, each a row a line,
//! its columns separated by a tab, `#` beginning a comment:
//!
//! - `terms.tsv`: `terms`, `redistributed` (`yes` where a file may be
//!   committed to atomos's repository -- a fuzz seed, a fixture -- and
//!   `no` where the terms do not say so), `stated` (where the terms are
//!   written: a URL, or `-` where the source states none) and `summary`;
//! - `sources.tsv`: `source`, `terms`, `version` (the commit, release or
//!   date it is pinned at), `home` (its URL), `listing` (how the survey
//!   lists its files, [`Listing`]), `gates` (those its files are used by)
//!   and `about`;
//! - `corpus.tsv`: `path` (`<source>/<name>`), `sha256`, `size`, `origin`
//!   (the URL the file, or the archive holding it, is fetched from: HTTPS,
//!   or HTTP where that is all the publisher offers, since the file is held
//!   to its digest), `member` (its path inside that archive, or `-`) and
//!   `gates`.
//!
//! The corpus table is written by the lab's survey from the sources it
//! names (`cargo xtask pdf-lab survey`), never by hand.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use atomos_uri::Reference;

/// The terms table as the crate carries it.
pub const TERMS: &str = include_str!("../data/terms.tsv");

/// The sources table as the crate carries it.
pub const SOURCES: &str = include_str!("../data/sources.tsv");

/// The corpus table as the crate carries it.
pub const CORPUS: &str = include_str!("../data/corpus.tsv");

/// The fuzz target whose corpus the seeds go into, beneath the workspace:
/// the one that reads a whole file as it arrived.
pub const SEED_CORPUS: &str = "fuzz/corpus/read_pdf_cross_reference";

/// The beginning of every seed's name in [`SEED_CORPUS`]: the files that
/// begin so are the corpus's seeds, and no other file there does.
pub const SEED_PREFIX: &str = "corpus-";

/// A gate that uses a corpus file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Gate {
    /// The parse-level gate (M22.193): every file read by the syntax with
    /// no panic, abort or timeout.
    Parse,
    /// The consensus gate (M22.194): every page drawn and judged against
    /// the reference engines' drawings.
    Render,
    /// The signature validation's attack corpus (M22.205).
    Signature,
    /// A seed of the fuzz targets: small, and of terms that let it be
    /// committed.
    Seed,
}

impl Gate {
    /// Every gate, in the order a row writes them.
    pub const ALL: [Self; 4] = [Self::Parse, Self::Render, Self::Signature, Self::Seed];

    /// The word a row writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Parse => "parse",
            Self::Render => "render",
            Self::Signature => "signature",
            Self::Seed => "seed",
        }
    }

    /// The gate `word` names.
    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|gate| gate.word() == word)
    }
}

/// A file's SHA-256.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Digest(pub [u8; 32]);

impl Digest {
    /// The digest `written` spells in 64 lower-case hexadecimal digits.
    #[must_use]
    pub fn read(written: &str) -> Option<Self> {
        atomos_hexadecimal::decode(written).ok().map(Self)
    }

    /// The digest of `bytes`.
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        Self(atomos_cryptography::digest::content(bytes))
    }
}

impl fmt::Display for Digest {
    /// In 64 lower-case hexadecimal digits, as a row writes it.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&atomos_hexadecimal::encode(self.0))
    }
}

/// The terms a source's files come under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Terms {
    /// Their name, as the other tables refer to them.
    pub name: String,
    /// Whether a file under them may be committed to atomos's repository.
    pub redistributed: bool,
    /// Where they are written; none where the source states none.
    pub stated: Option<String>,
    /// What they say, in a line.
    pub summary: String,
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
    /// The gates its files are used by.
    pub gates: BTreeSet<Gate>,
    /// What it is, in a line.
    pub about: String,
}

/// How the survey lists a source's files: each a URL it is fetched from
/// and, inside an archive, a member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Listing {
    /// `tree <path>`: the PDF files of a GitHub repository at the source's
    /// version beneath `<path>` (`.` for all of it), each fetched from
    /// the repository's raw files at that commit.
    Tree(String),
    /// `links <path>`: the files the `.link` files beneath `<path>` name,
    /// pdf.js's way of listing a test file it does not carry; each fetched
    /// from the URL its `.link` file holds.
    Links(String),
    /// `archive <url>`: the PDF members of a ZIP archive, or a tar archive
    /// packed with gzip, at `<url>` ([`Packing`] by its end): HTTPS, or
    /// HTTP as a file's origin may be,
    /// since each member is held to the digest the survey took.
    Archive(String),
    /// `hayro <kind>`: the files hayro's test manifest of `<kind>` names
    /// (`tests/manifest_<kind>.json` of its repository at the source's
    /// version), each fetched from hayro's asset host or its repository.
    Hayro(String),
    /// `files <url> ...`: PDF files a publisher offers one by one on a page
    /// of its own, each at its URL (HTTPS, or HTTP as a file's origin may
    /// be), named by its URL's last segment -- at least one, and no name
    /// twice --: each file's name and URL.
    Files(Vec<(String, String)>),
}

impl Listing {
    /// The listing `written` says, as a row writes it.
    #[must_use]
    pub fn read(written: &str) -> Option<Self> {
        let (kind, argument) = written.split_once(' ')?;
        let path = || {
            (argument == "." || is_plain_path(&format!("repository/{argument}")))
                .then(|| argument.to_owned())
        };
        match kind {
            "tree" => path().map(Self::Tree),
            "links" => path().map(Self::Links),
            "archive" => (is_origin(argument) && Packing::of(argument).is_some())
                .then(|| Self::Archive(argument.to_owned())),
            "hayro" => is_name(argument).then(|| Self::Hayro(argument.to_owned())),
            "files" => {
                let files: Vec<(String, String)> = argument
                    .split(' ')
                    .map(|url| {
                        file_name(url)
                            .filter(|name| is_origin(url) && is_pdf_name(name))
                            .map(|name| (name, url.to_owned()))
                    })
                    .collect::<Option<_>>()?;
                let names: BTreeSet<&str> = files.iter().map(|(name, _)| name.as_str()).collect();
                (names.len() == files.len()).then_some(Self::Files(files))
            }
            _ => None,
        }
    }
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
    /// The URL it, or the archive holding it, is fetched from: HTTPS, or
    /// HTTP where that is all its publisher offers.
    pub origin: String,
    /// Its path inside the archive at `origin`; none where `origin` is the
    /// file itself.
    pub member: Option<String>,
    /// The gates that use it.
    pub gates: BTreeSet<Gate>,
}

impl Entry {
    /// The name of its source: its path up to the first `/`.
    #[must_use]
    pub fn source(&self) -> &str {
        self.path.split_once('/').map_or("", |(source, _)| source)
    }

    /// Its row of the corpus table, as `corpus.tsv` holds it, with its end
    /// of line: the one writer of a row, which [`Manifest::admits`] reads
    /// back.
    #[must_use]
    pub fn row(&self) -> String {
        let gates: Vec<&str> = self.gates.iter().map(|gate| gate.word()).collect();
        format!(
            "{}\t{}\t{}\t{}\t{}\t{}\n",
            self.path,
            self.digest,
            self.size,
            self.origin,
            self.member.as_deref().unwrap_or("-"),
            gates.join(",")
        )
    }

    /// The name it is written under as a seed in [`SEED_CORPUS`]: its path,
    /// [`SEED_PREFIX`] before it and every character but a letter, a digit,
    /// `.` and `_` a `-` -- a `/` and a space among them -- so that a seed
    /// says where it came from in a name no tool has to quote.
    #[must_use]
    pub fn seed_name(&self) -> String {
        let name: String = self
            .path
            .chars()
            .map(|character| {
                if character.is_ascii_alphanumeric() || character == '.' || character == '_' {
                    character
                } else {
                    '-'
                }
            })
            .collect();
        format!("{SEED_PREFIX}{name}")
    }
}

/// How an archive that holds corpus files is packed, by its URL's end: what
/// the store and the survey read a member out of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Packing {
    /// A ZIP archive: `.zip`.
    Zip,
    /// A tar archive packed with gzip: `.tar.gz` or `.tgz`.
    TarGz,
}

impl Packing {
    /// How the archive at `url` is packed, or none where its end names no
    /// packing the lab reads.
    #[must_use]
    pub fn of(url: &str) -> Option<Self> {
        let lower = url.to_ascii_lowercase();
        let extension = lower.rsplit_once('.').map(|(_, extension)| extension);
        match extension {
            Some("zip") => Some(Self::Zip),
            Some("tgz") => Some(Self::TarGz),
            Some("gz") if lower.ends_with(".tar.gz") => Some(Self::TarGz),
            _ => None,
        }
    }
}

/// The three tables read and held to each other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    terms: BTreeMap<String, Terms>,
    /// In the table's order, which is the survey's.
    sources: Vec<Source>,
    entries: Vec<Entry>,
}

/// Which table a line is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Table {
    /// `terms.tsv`.
    Terms,
    /// `sources.tsv`.
    Sources,
    /// `corpus.tsv`.
    Corpus,
}

impl fmt::Display for Table {
    /// By its file's name.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Terms => "terms.tsv",
            Self::Sources => "sources.tsv",
            Self::Corpus => "corpus.tsv",
        })
    }
}

atomos_error::error! {
    /// Why the manifest does not read, at the line that says it.
    #[error("{table}, line {line}: {why}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Error {
        /// The table.
        pub table: Table,
        /// The line, counting from one.
        pub line: usize,
        /// What is wrong there.
        pub why: Why,
    }
}

atomos_error::error! {
    /// What is wrong with a line.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Why {
        /// A row of another number of columns than its table's.
        #[error("{found} columns where the table has {expected}")]
        Columns {
            /// How many its table has.
            expected: usize,
            /// How many the row has.
            found: usize,
        },
        /// A column left empty.
        #[error("the column {0} is empty")]
        Empty(&'static str),
        /// A name of terms or of a source given twice, or a path.
        #[error("{0:?} is given twice")]
        Twice(String),
        /// A name that is not one word of lower-case letters, digits, hyphens
        /// and full stops, as an SPDX identifier is written lower-case.
        #[error("{0:?} is not a name: lower-case letters, digits, hyphens and full stops")]
        Name(String),
        /// `redistributed` neither `yes` nor `no`.
        #[error("{0:?} is neither yes nor no")]
        YesNo(String),
        /// A URL that is not HTTPS, or for an origin not HTTP either.
        #[error("{0:?} is not an HTTPS URL, nor for a file's origin an HTTP one")]
        Url(String),
        /// A listing the survey does not know.
        #[error(
            "{0:?} is no listing: tree <path>, links <path>, archive <url>, hayro <kind> or files <url> ..."
        )]
        Listing(String),
        /// Terms a source names that the terms table does not have.
        #[error("the terms {0:?} are not in terms.tsv")]
        UnknownTerms(String),
        /// A path whose first part names no source.
        #[error("the path {0:?} names no source of sources.tsv")]
        UnknownSource(String),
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
        /// A gate the manifest does not know, or none.
        #[error("{0:?} is not a list of the gates parse, render, signature and seed")]
        Gates(String),
        /// A seed of terms that do not let it be committed.
        #[error("{0:?} is a seed, which is committed, but its terms are not redistributed")]
        SeedNotRedistributed(String),
        /// Terms no source names, or a source with no file.
        #[error("{0:?} is named by nothing")]
        Unused(String),
        /// A member of an archive whose URL names no packing the lab reads.
        #[error("{0:?} is no archive the lab reads: a .zip, .tar.gz or .tgz")]
        Packing(String),
    }
}

/// A table's rows: each line that is not empty and not a comment, split at
/// its tabs, with its number.
fn rows(text: &str) -> impl Iterator<Item = (usize, Vec<&str>)> {
    text.lines()
        .enumerate()
        .filter(|(_, line)| !line.is_empty() && !line.starts_with('#'))
        .map(|(index, line)| (index + 1, line.split('\t').collect()))
}

/// Where the file at `path` stands in the order `seed` gives the corpus:
/// the framed digest (`atomos_cryptography::digest::framed`) of the
/// order's domain, the seed's eight bytes little-endian and the path --
/// the same on every machine, and another order for another seed.
#[must_use]
pub fn order_key(seed: u64, path: &str) -> [u8; 32] {
    atomos_cryptography::digest::framed(
        "atomos-pdf-lab: the corpus ordered by a seed",
        &[&seed.to_le_bytes(), path.as_bytes()],
    )
}

/// Whether `word` is a name: lower-case letters, digits, hyphens and full
/// stops, beginning with a letter or a digit.
fn is_name(word: &str) -> bool {
    word.bytes()
        .next()
        .is_some_and(|first| first.is_ascii_lowercase() || first.is_ascii_digit())
        && word
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
}

/// The scheme of `url`, in lower case, where it reads as a URI of a host
/// by the one reader of URI references (RFC 3986).
fn hosted_scheme(url: &str) -> Option<String> {
    Reference::read(url)
        .ok()
        .filter(|read| {
            read.authority()
                .is_some_and(|authority| authority.host().is_some())
        })
        .and_then(|read| read.scheme().map(str::to_owned))
}

/// Whether `url` is an HTTPS URL with a host.
fn is_https(url: &str) -> bool {
    hosted_scheme(url).as_deref() == Some("https")
}

/// The name of the file at `url`, read by the one reader of URI references
/// (RFC 3986): its path's last segment, where it has one beyond the host.
fn file_name(url: &str) -> Option<String> {
    let read = Reference::read(url).ok()?;
    read.authority()?;
    read.path()
        .rsplit('/')
        .next()
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
}

/// Whether `name` is a PDF file's, by its suffix.
pub(crate) fn is_pdf_name(name: &str) -> bool {
    name.to_ascii_lowercase().ends_with(".pdf")
}

/// Whether `url` may be a file's origin: an HTTPS URL, or a plain-HTTP one
/// -- what pdf.js's links name -- since the file is held to its digest,
/// not to the way it came.
fn is_origin(url: &str) -> bool {
    matches!(hosted_scheme(url).as_deref(), Some("https" | "http"))
}

/// The gates `written` lists, each once, separated by commas.
fn gates(written: &str) -> Result<BTreeSet<Gate>, Why> {
    written
        .split(',')
        .map(Gate::named)
        .collect::<Option<BTreeSet<Gate>>>()
        .filter(|gates| gates.len() == written.split(',').count())
        .ok_or_else(|| Why::Gates(written.to_owned()))
}

/// Whether `path` is a plain relative path of two parts or more.
fn is_plain_path(path: &str) -> bool {
    let parts: Vec<&str> = path.split('/').collect();
    parts.len() >= 2
        && parts
            .iter()
            .all(|part| !part.is_empty() && *part != "." && *part != "..")
        && !path.chars().any(|c| c == '\\' || c.is_control())
}

/// The row `fields` of a table of `columns`, each column not empty.
fn columns<'a>(fields: Vec<&'a str>, names: &[&'static str]) -> Result<Vec<&'a str>, Why> {
    if fields.len() != names.len() {
        return Err(Why::Columns {
            expected: names.len(),
            found: fields.len(),
        });
    }
    if let Some((_, name)) = fields.iter().zip(names).find(|(field, _)| field.is_empty()) {
        return Err(Why::Empty(name));
    }
    Ok(fields)
}

impl Manifest {
    /// The manifest the crate carries.
    ///
    /// # Errors
    ///
    /// As [`Manifest::read`]; a test holds that it reads.
    pub fn pinned() -> Result<Self, Error> {
        Self::read(TERMS, SOURCES, CORPUS)
    }

    /// The manifest of the three tables, held to each other: every source's
    /// terms in the terms table, every path's first part a source, every
    /// seed of terms that are redistributed, no name and no path twice,
    /// and every term and every source named by something.
    ///
    /// # Errors
    ///
    /// [`Error`] at the first line that does not read or does not hold.
    pub fn read(terms: &str, sources: &str, corpus: &str) -> Result<Self, Error> {
        let at = |table, line| move |why| Error { table, line, why };
        let mut manifest = Self::read_sources(terms, sources)?;
        let mut paths = BTreeSet::new();
        let mut last = 0;
        for (line, fields) in rows(corpus) {
            let entry = manifest
                .corpus_row(fields)
                .map_err(at(Table::Corpus, line))?;
            if !paths.insert(entry.path.clone()) {
                return Err(at(Table::Corpus, line)(Why::Twice(entry.path)));
            }
            manifest.entries.push(entry);
            last = line;
        }
        let named: BTreeSet<&str> = manifest.entries.iter().map(Entry::source).collect();
        if let Some(source) = manifest
            .sources
            .iter()
            .find(|source| !named.contains(source.name.as_str()))
        {
            return Err(at(Table::Corpus, last)(Why::Unused(source.name.clone())));
        }
        Ok(manifest)
    }

    /// The rows of the corpus table `corpus` that read with these sources
    /// -- a former table's, whose files a survey takes over where the store
    /// holds them ([`crate::survey::Kept`]) -- and how many do not: a row
    /// of a source no longer named, or one that does not read. Nothing is
    /// held of the table as a whole, as [`Manifest::read`] holds it: a
    /// source added since, which no row names yet, keeps the others.
    #[must_use]
    pub fn rows_reading(&self, corpus: &str) -> (Vec<Entry>, usize) {
        let mut read = Vec::new();
        let mut unread = 0;
        for (_, fields) in rows(corpus) {
            match self.corpus_row(fields) {
                Ok(entry) => read.push(entry),
                Err(_) => unread += 1,
            }
        }
        (read, unread)
    }

    /// The terms and sources tables alone, held to each other as
    /// [`Manifest::read`] holds them, with no file: what the survey lists
    /// the files from.
    ///
    /// # Errors
    ///
    /// [`Error`] at the first line of either table that does not read or
    /// does not hold.
    pub fn read_sources(terms: &str, sources: &str) -> Result<Self, Error> {
        let at = |table, line| move |why| Error { table, line, why };
        let mut manifest = Self {
            terms: BTreeMap::new(),
            sources: Vec::new(),
            entries: Vec::new(),
        };
        for (line, fields) in rows(terms) {
            let read = manifest.terms_row(fields).map_err(at(Table::Terms, line))?;
            manifest.terms.insert(read.name.clone(), read);
        }
        let mut last = 0;
        for (line, fields) in rows(sources) {
            let read = manifest
                .source_row(fields)
                .map_err(at(Table::Sources, line))?;
            manifest.sources.push(read);
            last = line;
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
            return Err(at(Table::Sources, last)(Why::Unused(terms.clone())));
        }
        Ok(manifest)
    }

    /// The terms and sources the crate carries.
    ///
    /// # Errors
    ///
    /// As [`Manifest::read_sources`].
    pub fn pinned_sources() -> Result<Self, Error> {
        Self::read_sources(TERMS, SOURCES)
    }

    /// A row of the terms table.
    fn terms_row(&self, fields: Vec<&str>) -> Result<Terms, Why> {
        let fields = columns(fields, &["terms", "redistributed", "stated", "summary"])?;
        let name = fields[0];
        if !is_name(name) {
            return Err(Why::Name(name.to_owned()));
        }
        if self.terms.contains_key(name) {
            return Err(Why::Twice(name.to_owned()));
        }
        let redistributed = match fields[1] {
            "yes" => true,
            "no" => false,
            other => return Err(Why::YesNo(other.to_owned())),
        };
        let stated = match fields[2] {
            "-" => None,
            url if is_https(url) => Some(url.to_owned()),
            other => return Err(Why::Url(other.to_owned())),
        };
        Ok(Terms {
            name: name.to_owned(),
            redistributed,
            stated,
            summary: fields[3].to_owned(),
        })
    }

    /// A row of the sources table.
    fn source_row(&self, fields: Vec<&str>) -> Result<Source, Why> {
        let fields = columns(
            fields,
            &[
                "source", "terms", "version", "home", "listing", "gates", "about",
            ],
        )?;
        let name = fields[0];
        if !is_name(name) {
            return Err(Why::Name(name.to_owned()));
        }
        if self.source(name).is_some() {
            return Err(Why::Twice(name.to_owned()));
        }
        if !self.terms.contains_key(fields[1]) {
            return Err(Why::UnknownTerms(fields[1].to_owned()));
        }
        if !is_https(fields[3]) {
            return Err(Why::Url(fields[3].to_owned()));
        }
        let listing = Listing::read(fields[4]).ok_or_else(|| Why::Listing(fields[4].to_owned()))?;
        let gates = gates(fields[5])?;
        if gates.contains(&Gate::Seed) {
            return Err(Why::Gates(fields[5].to_owned()));
        }
        Ok(Source {
            name: name.to_owned(),
            terms: fields[1].to_owned(),
            version: fields[2].to_owned(),
            home: fields[3].to_owned(),
            listing,
            gates,
            about: fields[6].to_owned(),
        })
    }

    /// A row of the corpus table.
    fn corpus_row(&self, fields: Vec<&str>) -> Result<Entry, Why> {
        let fields = columns(
            fields,
            &["path", "sha256", "size", "origin", "member", "gates"],
        )?;
        let path = fields[0];
        if !is_plain_path(path) {
            return Err(Why::Path(path.to_owned()));
        }
        let source_name = path.split_once('/').map_or(path, |(source, _)| source);
        let Some(source) = self.source(source_name) else {
            return Err(Why::UnknownSource(path.to_owned()));
        };
        let digest = Digest::read(fields[1]).ok_or_else(|| Why::Digest(fields[1].to_owned()))?;
        let size = fields[2]
            .parse::<u64>()
            .ok()
            .filter(|size| *size > 0 && fields[2].bytes().all(|b| b.is_ascii_digit()))
            .ok_or_else(|| Why::Size(fields[2].to_owned()))?;
        if !is_origin(fields[3]) {
            return Err(Why::Url(fields[3].to_owned()));
        }
        let member = match fields[4] {
            "-" => None,
            member if is_plain_path(&format!("archive/{member}")) => Some(member.to_owned()),
            other => return Err(Why::Path(other.to_owned())),
        };
        if member.is_some() && Packing::of(fields[3]).is_none() {
            return Err(Why::Packing(fields[3].to_owned()));
        }
        let gates = gates(fields[5])?;
        if gates.contains(&Gate::Seed)
            && !self
                .terms
                .get(&source.terms)
                .is_some_and(|t| t.redistributed)
        {
            return Err(Why::SeedNotRedistributed(path.to_owned()));
        }
        Ok(Entry {
            path: path.to_owned(),
            digest,
            size,
            origin: fields[3].to_owned(),
            member,
            gates,
        })
    }

    /// Whether `entry` is a file the corpus table can hold, as its reader
    /// reads its row: what the survey asks of a file before it writes it.
    ///
    /// # Errors
    ///
    /// The [`Why`] its row would be refused for.
    pub fn admits(&self, entry: &Entry) -> Result<(), Why> {
        let row = entry.row();
        self.corpus_row(row.trim_end_matches('\n').split('\t').collect())
            .map(drop)
    }

    /// Every file, in the table's order.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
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

    /// The terms `source` comes under.
    #[must_use]
    pub fn terms(&self, source: &Source) -> Option<&Terms> {
        self.terms.get(&source.terms)
    }

    /// The terms of `entry`.
    #[must_use]
    pub fn terms_of(&self, entry: &Entry) -> Option<&Terms> {
        self.source(entry.source())
            .and_then(|source| self.terms(source))
    }

    /// Whether `entry` lies on a third party's server, which a `.link`
    /// names ([`Listing::Links`]): a server that may be gone, so that what
    /// it does not give is said and read without, where every other file
    /// lies on its source's own host and is had or a failure.
    #[must_use]
    pub fn linked(&self, entry: &Entry) -> bool {
        self.source(entry.source())
            .is_some_and(|source| matches!(source.listing, Listing::Links(_)))
    }

    /// Every file `gate` uses.
    pub fn used_by(&self, gate: Gate) -> impl Iterator<Item = &Entry> {
        self.entries
            .iter()
            .filter(move |entry| entry.gates.contains(&gate))
    }

    /// The sample of `count` files `gate` uses that `seed` chooses: the
    /// files ordered by their [`order_key`] under `seed`, and the first
    /// `count` taken -- the same
    /// files for the same seed and manifest on every machine, and every
    /// file where `count` is as many or more.
    #[must_use]
    pub fn sample(&self, gate: Gate, seed: u64, count: usize) -> Vec<&Entry> {
        let mut keyed: Vec<([u8; 32], &Entry)> = self
            .used_by(gate)
            .map(|entry| (order_key(seed, &entry.path), entry))
            .collect();
        keyed.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.path.cmp(&b.1.path)));
        keyed
            .into_iter()
            .take(count)
            .map(|(_, entry)| entry)
            .collect()
    }

    /// The files the parse-level gate reads at `reach`: in the release
    /// tier's every file the gate uses; in stage 2's the sample of
    /// [`PARSE_SAMPLE`] that [`PARSE_SEED`] chooses, drawn from the files a
    /// source's repository holds at its pinned commit -- fetched by
    /// themselves from the repository's host, never from an archive of
    /// gibibytes or a third party's server a `.link` names, which would
    /// make a stage's verdict another host's. The files the preparation
    /// lays (`cargo xtask pdf-lab lay`) and the files the corpus gates read
    /// -- the parse-level gate and the interpretation gate, by
    /// [`crate::gate::read_laid`] -- are these, chosen here alone.
    #[must_use]
    pub fn parse_gate(&self, reach: Reach) -> Vec<&Entry> {
        match reach {
            Reach::Whole => self.used_by(Gate::Parse).collect(),
            Reach::Sample => self
                .sample(Gate::Parse, PARSE_SEED, usize::MAX)
                .into_iter()
                .filter(|entry| {
                    self.source(entry.source())
                        .is_some_and(|source| matches!(source.listing, Listing::Tree(_)))
                })
                .take(PARSE_SAMPLE)
                .collect(),
        }
    }
}

/// The seed the parse-level gate's sample is chosen by: the day the gate
/// was made, 2026-12-24, written as a number.
pub const PARSE_SEED: u64 = 20_261_224;

/// How many files the parse-level gate's sample holds.
pub const PARSE_SAMPLE: usize = 300;

/// The variable the CI's driver names a run's tier in (`commit`,
/// `feature` or `release`), which its jobs and the tests they run are
/// handed -- never a task `cargo xtask` hands on, which is told the tier
/// by its arguments.
pub const TIER: &str = "ATOMOS_CI_TIER";

/// How much of the corpus the parse-level gate reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    /// Stage 2's: the sample ([`Manifest::parse_gate`]).
    Sample,
    /// The release tier's: every file the gate uses.
    Whole,
}

impl Reach {
    /// The reach of the tier `tier` names, as [`TIER`] gives it to the
    /// gate and `--tier` to the lay: the release tier's whole corpus, and
    /// the sample in every other tier and where none is named -- a
    /// person's run by hand.
    #[must_use]
    pub fn of_tier(tier: Option<&std::ffi::OsStr>) -> Self {
        if tier.is_some_and(|tier| tier == "release") {
            Self::Whole
        } else {
            Self::Sample
        }
    }
}
