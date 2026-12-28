// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The engines a run measures, each pinned (roadmap M22.685): the
//! reference engines -- the fastest known implementation of each format,
//! each built from its official release at one version in the lab's own
//! directory on a build machine, never installed and never linked into
//! anything atomos ships -- and atomos's own codecs, each the crate whose
//! code atomos runs, at the version the workspace's lock pins.
//!
//! `engines.tsv` holds a row an engine: `engine` (its name, as a reading
//! names it), `kind` ([`Kind`]), `version` (as the engine reports it when
//! it runs), `release` (the URL of the release's archive: a project's
//! tarball, a crate's `.crate`), `sha256` (that archive's, as a lock names
//! a crate's checksum), `size`, `licence` (SPDX, as the release states it)
//! and `build` (the line it was built with). A reading whose engine is not
//! here, or that reports another version, is refused ([`Engines::admits`]):
//! a figure is a pinned engine's or none.

use std::collections::BTreeMap;

use atomos_pdf_lab::manifest::Digest;
use atomos_pdf_lab::words::{byte_count, is_https, is_name};
use atomos_tsv::{Form, Misfit};

/// The engines table as the crate carries it.
pub const ENGINES: &str = include_str!("../data/engines.tsv");

/// The engines table's columns, as its header declares them.
pub const FORM: Form<8> = Form::new([
    "engine", "kind", "version", "release", "sha256", "size", "licence", "build",
]);

/// What an engine is to the lab.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// A reference: the fastest known engine of a format, measured beside
    /// atomos's own and never linked into what atomos ships.
    Reference,
    /// atomos's own codec, the crate whose code atomos runs.
    Atomos,
}

impl Kind {
    /// The word a row writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Reference => "reference",
            Self::Atomos => "atomos",
        }
    }

    /// The kind `word` names.
    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        [Self::Reference, Self::Atomos]
            .into_iter()
            .find(|kind| kind.word() == word)
    }
}

/// An engine, pinned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Engine {
    /// Its name.
    pub name: String,
    /// What it is to the lab.
    pub kind: Kind,
    /// Its version, as it reports it.
    pub version: String,
    /// The URL of its release's archive.
    pub release: String,
    /// That archive's SHA-256.
    pub digest: Digest,
    /// That archive's size in bytes.
    pub size: u64,
    /// Its licence, as its release states it.
    pub licence: String,
    /// The line it was built with.
    pub build: String,
}

/// The engines, by name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Engines {
    engines: BTreeMap<String, Engine>,
}

/// Why the engines table does not read, at the line that says it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("engines.tsv, line {line}: {why}")]
pub struct Error {
    /// The line, counting from one.
    pub line: usize,
    /// What is wrong there.
    pub why: Why,
}

/// What is wrong with a row of the engines table.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Why {
    /// A row not of the table's form.
    #[error(transparent)]
    Form(#[from] Misfit),
    /// An engine's name that is no name.
    #[error("{0:?} is not a name: lower-case letters, digits, hyphens and full stops")]
    Name(String),
    /// An engine given twice.
    #[error("{0:?} is given twice")]
    Twice(String),
    /// A kind neither `reference` nor `atomos`.
    #[error("{0:?} is neither reference nor atomos")]
    Kind(String),
    /// A release that is not an HTTPS URL.
    #[error("{0:?} is not an HTTPS URL")]
    Url(String),
    /// A digest that is not 64 lower-case hexadecimal digits.
    #[error("{0:?} is not a SHA-256 in 64 lower-case hexadecimal digits")]
    Digest(String),
    /// A size that is not a number of bytes above nought.
    #[error("{0:?} is not a size in bytes above nought")]
    Size(String),
}

/// Why a reading's engine is not admitted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    /// No engine of the name is pinned.
    #[error("{0:?} is no engine of engines.tsv")]
    Unknown(String),
    /// The engine reported another version than the one pinned.
    #[error("{engine} reported version {reported}, where engines.tsv pins {pinned}")]
    Version {
        /// The engine.
        engine: String,
        /// The version it reported.
        reported: String,
        /// The version pinned.
        pinned: String,
    },
}

impl Engines {
    /// The engines the crate carries.
    ///
    /// # Errors
    ///
    /// As [`Engines::read`]; a test holds that it reads.
    pub fn pinned() -> Result<Self, Error> {
        Self::read(ENGINES)
    }

    /// The engines of the table `text`.
    ///
    /// # Errors
    ///
    /// [`Error`] at the first row that does not read, or that names an
    /// engine given before.
    pub fn read(text: &str) -> Result<Self, Error> {
        let mut engines = BTreeMap::new();
        for fields in FORM.rows(text) {
            let fields = fields.map_err(|refused| Error {
                line: refused.line,
                why: refused.misfit.into(),
            })?;
            let line = fields.line;
            let at = |why| Error { line, why };
            let engine = row(fields.values).map_err(at)?;
            if engines.contains_key(&engine.name) {
                return Err(at(Why::Twice(engine.name)));
            }
            engines.insert(engine.name.clone(), engine);
        }
        Ok(Self { engines })
    }

    /// The engine `name`.
    #[must_use]
    pub fn engine(&self, name: &str) -> Option<&Engine> {
        self.engines.get(name)
    }

    /// Every engine, by name.
    pub fn engines(&self) -> impl Iterator<Item = &Engine> {
        self.engines.values()
    }

    /// The engine `name` where it reported `version`, the one pinned.
    ///
    /// # Errors
    ///
    /// [`Refused::Unknown`] for an engine not pinned, [`Refused::Version`]
    /// for one that reported another version.
    pub fn admits(&self, name: &str, version: &str) -> Result<&Engine, Refused> {
        let engine = self
            .engine(name)
            .ok_or_else(|| Refused::Unknown(name.to_owned()))?;
        if engine.version != version {
            return Err(Refused::Version {
                engine: name.to_owned(),
                reported: version.to_owned(),
                pinned: engine.version.clone(),
            });
        }
        Ok(engine)
    }
}

/// A row of the engines table.
fn row(values: [&str; 8]) -> Result<Engine, Why> {
    let [name, kind, version, release, sha256, size, licence, build] = values;
    if !is_name(name) {
        return Err(Why::Name(name.to_owned()));
    }
    let kind = Kind::named(kind).ok_or_else(|| Why::Kind(kind.to_owned()))?;
    if !is_https(release) {
        return Err(Why::Url(release.to_owned()));
    }
    let digest = Digest::read(sha256).ok_or_else(|| Why::Digest(sha256.to_owned()))?;
    let size = byte_count(size).ok_or_else(|| Why::Size(size.to_owned()))?;
    Ok(Engine {
        name: name.to_owned(),
        kind,
        version: version.to_owned(),
        release: release.to_owned(),
        digest,
        size,
        licence: licence.to_owned(),
        build: build.to_owned(),
    })
}
