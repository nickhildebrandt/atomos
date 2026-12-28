// SPDX-License-Identifier: Apache-2.0

//! A crate's origin as its manifest declares it, read by the workspace's one
//! typed reader of it: `[package.metadata.atomos.origin]`, its `kind`, and
//! for every kind but `own` the `[[package.metadata.atomos.origin.upstream]]`
//! it comes from (CONTRIBUTING §5d rule 47) -- on the small reading of TOML
//! every other reading of a manifest here is made on.
//!
//! The reader is the declaration's only constructor: an [`Origin`] that
//! exists is whole. A manifest without the table, a key the table does not
//! have, a kind of no name below, a field a kind does not take and a key
//! written anywhere but on its own line of its own table are each the
//! reader's error, never a value read past.
//!
//! A ported upstream also names itself as a person meets it -- its `title`,
//! its `family` where it has one, the `binaries` it installs -- and the
//! point it is followed at is said in one of two forms: a release, by its
//! tag, or a commit, in full, with the day it was `committed`. An app's
//! build script states that point to the app's model by [`stated`], so
//! that the about dialog shows what the manifest declares and nothing
//! typed a second time (the desktop's rulebook, R23.12).

use std::fmt;
use std::path::Path;

use crate::Unread;
use crate::toml::{Statement, Token, statements, string, strings};

/// This reader's own source and the TOML statements' it reads with, each
/// by its path in the workspace and as a program was built from it: a
/// program that derives the register of adopted code from the manifests
/// holds them, to say whether a checkout's reader is the one it was built
/// from (`atomos_ci::schedule::CODE`, through C-ORIGIN-1's `SOURCES`).
pub const SOURCES: [(&str, &[u8]); 2] = [
    (
        "crates/atomos-cargo/src/origin/mod.rs",
        include_bytes!("mod.rs"),
    ),
    (
        "crates/atomos-cargo/src/toml.rs",
        include_bytes!("../toml.rs"),
    ),
];

/// The table of a manifest the origin is declared in.
pub const TABLE: &str = "package.metadata.atomos.origin";

/// The table's names, dotted apart.
const PATH: [&str; 4] = ["package", "metadata", "atomos", "origin"];

/// The variable a build script states an app's upstream's title in, as
/// [`stated`] writes it.
pub const TITLE: &str = "ATOMOS_ORIGIN_TITLE";

/// The variable a build script states the release an app's upstream is
/// followed at in: empty where it is followed at a commit.
pub const RELEASE: &str = "ATOMOS_ORIGIN_RELEASE";

/// The variable a build script states the day the commit an app's upstream
/// is followed at was committed in: empty where it is followed at a
/// release.
pub const DAY: &str = "ATOMOS_ORIGIN_DAY";

/// The variable a build script states an app's upstream's licence in, an
/// SPDX expression as upstream states it.
pub const LICENCE: &str = "ATOMOS_ORIGIN_LICENCE";

/// The fewest hexadecimal digits in a row a person reads as a commit: Git's
/// shortest abbreviation, and so more than a release a person reads may
/// hold.
const COMMIT_DIGITS: usize = 7;

/// What a crate's code is, by where it comes from (CONTRIBUTING §5d rule
/// 47, decision 0125 as amended on 2026-12-24).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// atomos's own code.
    Own,
    /// Another's source files taken in and followed file by file, whatever
    /// their language, held to the whole standard and atomos's own from
    /// then on.
    Adopted,
    /// Another's program re-implemented and followed as a whole, release by
    /// release, a module taken over naming its origin in its `//!`.
    Ported,
    /// Another's work read, and no line of it translated.
    Studied,
    /// Code generated from another's data.
    Generated,
}

impl Kind {
    /// Every kind, in the order the declaration names them.
    pub const ALL: [Self; 5] = [
        Self::Own,
        Self::Adopted,
        Self::Ported,
        Self::Studied,
        Self::Generated,
    ];

    /// The kind's word, as `kind` writes it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Own => "own",
            Self::Adopted => "adopted",
            Self::Ported => "ported",
            Self::Studied => "studied",
            Self::Generated => "generated",
        }
    }

    /// Whether code of the kind follows its upstream: whether its upstreams
    /// say the release or commit read and followed now.
    #[must_use]
    pub fn follows_upstream(self) -> bool {
        matches!(self, Self::Adopted | Self::Ported)
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// Where an upstream's code is published.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Source {
    /// crates.io: its versions are releases of the crate of the upstream's
    /// name.
    CratesIo,
    /// A Git repository, by its URL: its versions are its tags or its
    /// commits.
    Git(String),
}

impl fmt::Display for Source {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CratesIo => formatter.write_str("crates.io"),
            Self::Git(url) => write!(formatter, "git+{url}"),
        }
    }
}

/// An upstream a crate's code comes from, as its manifest declares it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Upstream {
    name: String,
    source: Source,
    version: String,
    follows: Option<String>,
    licence: String,
    published: Option<String>,
    checksum: Option<String>,
    title: Option<String>,
    family: Option<String>,
    binaries: Vec<String>,
    committed: Option<String>,
}

impl Upstream {
    /// Its name: a crate's on crates.io, else its repository's.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Where it is published.
    #[must_use]
    pub fn source(&self) -> &Source {
        &self.source
    }

    /// The release or commit the code was taken, ported, studied or
    /// generated from.
    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }

    /// The release or commit read and followed now: adopted and ported code
    /// alone has one.
    #[must_use]
    pub fn follows(&self) -> Option<&str> {
        self.follows.as_deref()
    }

    /// Its licence, an SPDX expression as upstream states it.
    #[must_use]
    pub fn licence(&self) -> &str {
        &self.licence
    }

    /// The crates.io release nearest below the commit followed: an adopted
    /// Git upstream's that publishes its crate there too, what the
    /// advisories against the code are judged by, since no advisory
    /// database names a commit.
    #[must_use]
    pub fn published(&self) -> Option<&str> {
        self.published.as_deref()
    }

    /// The SHA-256 of the `.crate` of the release an advisory's lock names:
    /// the release an adopted crates.io upstream is followed at, or the
    /// release an adopted Git upstream names as [`Upstream::published`].
    #[must_use]
    pub fn checksum(&self) -> Option<&str> {
        self.checksum.as_deref()
    }

    /// The project's name at the point followed, as a person meets it,
    /// derived as CONTRIBUTING §5d rule 47 says: its app's name with its
    /// family's before it where that is not the project's own, `GNOME
    /// Weather`; a name of the project's own alone, `Vocalis`. A ported
    /// upstream's alone.
    #[must_use]
    pub fn title(&self) -> Option<&str> {
        self.title.as_deref()
    }

    /// The family of projects it belongs to, where it has one: `GNOME`. A
    /// ported upstream's alone; never shown again beside a title that
    /// already begins with it.
    #[must_use]
    pub fn family(&self) -> Option<&str> {
        self.family.as_deref()
    }

    /// The programs it installs, by the names a person runs them by: the
    /// Console's upstream's `kgx`. None for a ported upstream that installs
    /// none, and for every other.
    #[must_use]
    pub fn binaries(&self) -> &[String] {
        &self.binaries
    }

    /// The day the commit followed was committed, `YYYY-MM-DD` in UTC: a
    /// ported upstream's followed at a commit alone. One followed at a
    /// release is said by the release's tag, [`Upstream::follows`].
    #[must_use]
    pub fn committed(&self) -> Option<&str> {
        self.committed.as_deref()
    }
}

impl fmt::Display for Upstream {
    /// Every field the declaration says of where the code comes from:
    /// `rustix 1.1.6 of crates.io, following 1.1.7, under MIT, its .crate's
    /// SHA-256 <digest>`, and of a Git upstream that publishes its crate,
    /// `published on crates.io as 0.7.0` before the checksum; the names a
    /// ported upstream gives a person are no part of it.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let follows = self
            .follows
            .as_ref()
            .map_or_default(|follows| format!(", following {follows}"));
        let published = self
            .published
            .as_ref()
            .map_or_default(|published| format!(", published on crates.io as {published}"));
        let checksum = self
            .checksum
            .as_ref()
            .map_or_default(|checksum| format!(", its .crate's SHA-256 {checksum}"));
        write!(
            formatter,
            "{} {} of {}{follows}, under {}{published}{checksum}",
            self.name, self.version, self.source, self.licence
        )
    }
}

/// A crate's origin: its kind, and the upstreams its code comes from -- none
/// for `own`, one or more for every other kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    kind: Kind,
    upstreams: Vec<Upstream>,
}

impl Origin {
    /// Its kind.
    #[must_use]
    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// Its upstreams, in the order the manifest declares them.
    #[must_use]
    pub fn upstreams(&self) -> &[Upstream] {
        &self.upstreams
    }
}

/// Why a manifest declares no origin that can be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The manifest is not read by the reading of TOML every manifest is
    /// read by.
    #[error("is not read as a manifest")]
    Toml(#[source] crate::Error),
    /// The manifest has no `[package.metadata.atomos.origin]`.
    #[error(
        "declares no [{TABLE}]: every crate says what it is (own, adopted, ported, studied or generated)"
    )]
    Absent,
    /// A key of the declaration is not a table where one is asked, or a
    /// field is not a string.
    #[error("{key} is {what}")]
    Shape {
        /// The key, as a path from the origin's table.
        key: String,
        /// What it should be.
        what: &'static str,
    },
    /// A key of the declaration written elsewhere than on its own line of
    /// its own table: dotted from a table above it, or inline.
    #[error(
        "{key} is written on line {line} outside its own table: the declaration says each key on its own line of [{TABLE}] or of an [[{TABLE}.upstream]]"
    )]
    Placed {
        /// The key, as a path from the manifest's top.
        key: String,
        /// Its line, from one.
        line: usize,
    },
    /// A key the declaration does not have.
    #[error("{key} is no key of [{TABLE}]{beneath}: it has {known}")]
    Unknown {
        /// The key.
        key: String,
        /// Which table of the declaration it is in.
        beneath: &'static str,
        /// The keys that table has.
        known: &'static str,
    },
    /// A field the kind asks for is not there.
    #[error("{key} is missing: {why}")]
    Missing {
        /// The key.
        key: String,
        /// Why the kind asks for it.
        why: &'static str,
    },
    /// A field the kind does not take.
    #[error("{key} is no field of {kind} code: {why}")]
    Unwanted {
        /// The key.
        key: String,
        /// The kind.
        kind: Kind,
        /// Why it does not take it.
        why: &'static str,
    },
    /// The kind is none of the five.
    #[error("kind {0:?} is none of own, adopted, ported, studied and generated")]
    Kind(String),
    /// A value is out of its form.
    #[error("{key} = {value:?} {why}")]
    Malformed {
        /// The key.
        key: String,
        /// Its value.
        value: String,
        /// What its form is.
        why: &'static str,
    },
    /// A crates.io upstream followed at a release before the one taken.
    #[error("{name} follows {follows}, before the {version} it was taken from")]
    Behind {
        /// The upstream.
        name: String,
        /// The release taken.
        version: String,
        /// The release followed.
        follows: String,
    },
    /// Two upstreams of one name, a key said twice in one table, or the
    /// table declared twice.
    #[error("{0} is declared twice")]
    Twice(String),
}

/// The keys of the origin's table.
const ORIGIN_KEYS: &str = "kind and upstream";

/// The keys of an upstream's table, in order.
const UPSTREAM: [&str; 11] = [
    "binaries",
    "checksum",
    "committed",
    "family",
    "follows",
    "licence",
    "name",
    "published",
    "source",
    "title",
    "version",
];

/// The keys of an upstream's table, as an error says them.
const UPSTREAM_KEYS: &str = "binaries, checksum, committed, family, follows, licence, name, \
                             published, source, title and version";

/// The prefix of a Git source.
const GIT: &str = "git+";

/// A table of the declaration as read: each key with its value's tokens.
type Fields<'a> = Vec<(&'a str, &'a [Token])>;

/// Where a statement of the manifest stands, by the last header above it.
enum Place {
    /// In a table above the origin's or beside it, whose names are these.
    Elsewhere(Vec<String>),
    /// In `[package.metadata.atomos.origin]`.
    Origin,
    /// In the upstream of this index.
    Upstream(usize),
}

/// The origin the member manifest `manifest` declares.
///
/// # Errors
///
/// [`Error`]: a manifest the reading of TOML cannot place, no declaration,
/// or one that is not whole, not in its form, or not written as its tables.
pub fn read(manifest: &str) -> Result<Origin, Error> {
    let statements = statements(manifest).map_err(Error::Toml)?;
    let tables = tables(&statements)?;
    if !tables.declared {
        return Err(Error::Absent);
    }
    let kind = kind(&tables.origin.unwrap_or_default())?;
    if kind == Kind::Own && !tables.upstreams.is_empty() {
        return Err(Error::Unwanted {
            key: "upstream".to_owned(),
            kind,
            why: "atomos's own code comes from no upstream",
        });
    }
    if kind != Kind::Own && tables.upstreams.is_empty() {
        return Err(Error::Missing {
            key: "upstream".to_owned(),
            why: "code of every kind but own names where it comes from",
        });
    }
    let mut upstreams: Vec<Upstream> = Vec::with_capacity(tables.upstreams.len());
    for entry in &tables.upstreams {
        let upstream = upstream(kind, entry)?;
        if upstreams.iter().any(|known| known.name == upstream.name) {
            return Err(Error::Twice(upstream.name));
        }
        upstreams.push(upstream);
    }
    Ok(Origin { kind, upstreams })
}

/// The declaration's tables as a manifest's statements write them.
struct Tables<'a> {
    /// Whether any header of the declaration is written.
    declared: bool,
    /// `[package.metadata.atomos.origin]`'s own pairs, where it is written.
    origin: Option<Fields<'a>>,
    /// Each `[[package.metadata.atomos.origin.upstream]]`'s pairs, in order.
    upstreams: Vec<Fields<'a>>,
}

/// The declaration's tables among `statements`: each pair in the table its
/// header above opens, every pair elsewhere held to say nothing of the
/// origin ([`placed`]).
fn tables(statements: &[Statement]) -> Result<Tables<'_>, Error> {
    let mut tables = Tables {
        declared: false,
        origin: None,
        upstreams: Vec::new(),
    };
    let mut place = Place::Elsewhere(Vec::new());
    for statement in statements {
        match statement {
            Statement::Header { names, array, .. } => {
                place = match beneath(names) {
                    None => Place::Elsewhere(names.clone()),
                    Some(beneath) => {
                        tables.declared = true;
                        opened(beneath, *array, &mut tables)?
                    }
                };
            }
            Statement::Pair { key, value, line } => {
                let fields = match &place {
                    Place::Elsewhere(above) => {
                        let path: Vec<String> = above.iter().chain(key).cloned().collect();
                        placed(&path, value, *line)?;
                        continue;
                    }
                    Place::Origin => tables.origin.get_or_insert_default(),
                    Place::Upstream(index) => &mut tables.upstreams[*index],
                };
                let [name] = key.as_slice() else {
                    return Err(Error::Placed {
                        key: key.join("."),
                        line: *line,
                    });
                };
                if fields.iter().any(|(known, _)| known == name) {
                    return Err(Error::Twice(name.clone()));
                }
                fields.push((name, value));
            }
        }
    }
    Ok(tables)
}

/// The table a header of the declaration opens, by its names `beneath` the
/// origin's and whether it is of an array of tables, added to `tables`.
fn opened(beneath: &[String], array: bool, tables: &mut Tables<'_>) -> Result<Place, Error> {
    match (beneath, array) {
        ([], false) => {
            if tables.origin.replace(Vec::new()).is_some() {
                return Err(Error::Twice(TABLE.to_owned()));
            }
            Ok(Place::Origin)
        }
        ([], true) => Err(Error::Shape {
            key: "origin".to_owned(),
            what: "no table, but an array of tables",
        }),
        ([upstream], true) if upstream == "upstream" => {
            tables.upstreams.push(Vec::new());
            Ok(Place::Upstream(tables.upstreams.len() - 1))
        }
        ([upstream], false) if upstream == "upstream" => Err(Error::Shape {
            key: "upstream".to_owned(),
            what: "no array of tables",
        }),
        ([upstream, ..], _) if upstream == "upstream" => Err(Error::Unknown {
            key: beneath.join("."),
            beneath: "'s upstream",
            known: UPSTREAM_KEYS,
        }),
        (_, _) => Err(Error::Unknown {
            key: beneath.join("."),
            beneath: "",
            known: ORIGIN_KEYS,
        }),
    }
}

/// The kind the origin's own `table` declares, every other key of it
/// refused.
fn kind(table: &Fields<'_>) -> Result<Kind, Error> {
    for (key, value) in table {
        match *key {
            "kind" => {}
            "upstream" => {
                return Err(Error::Shape {
                    key: "upstream".to_owned(),
                    what: if value.first() == Some(&Token::Mark('[')) {
                        "no array of tables, but an array written inline"
                    } else {
                        "no array of tables"
                    },
                });
            }
            other => {
                return Err(Error::Unknown {
                    key: other.to_owned(),
                    beneath: "",
                    known: ORIGIN_KEYS,
                });
            }
        }
    }
    let Some((_, value)) = table.iter().find(|(key, _)| *key == "kind") else {
        return Err(Error::Missing {
            key: "kind".to_owned(),
            why: "the origin's kind",
        });
    };
    let name = string(value).ok_or_else(|| Error::Shape {
        key: "kind".to_owned(),
        what: "no string",
    })?;
    Kind::ALL
        .into_iter()
        .find(|kind| kind.word() == name)
        .ok_or_else(|| Error::Kind(name.to_owned()))
}

/// The names of a header beneath the origin's table, none for the table
/// itself; `None` for a header elsewhere.
fn beneath(names: &[String]) -> Option<&[String]> {
    (names.len() >= PATH.len() && names.iter().zip(PATH).all(|(name, part)| name == part))
        .then(|| &names[PATH.len()..])
}

/// A pair at `path` from the manifest's top, outside the declaration's
/// tables, held to say nothing of the origin: one that reaches into it --
/// a dotted key, or an inline table on the way to it -- is refused, and the
/// origin's own name given anything but a table is out of its shape.
fn placed(path: &[String], value: &[Token], line: usize) -> Result<(), Error> {
    let on_the_way = path.len() < PATH.len()
        && path.iter().zip(PATH).all(|(name, part)| name == part)
        && value.first() == Some(&Token::Mark('{'));
    match beneath(path) {
        Some([]) if value.first() != Some(&Token::Mark('{')) => Err(Error::Shape {
            key: "origin".to_owned(),
            what: "no table",
        }),
        Some(_) => Err(Error::Placed {
            key: path.join("."),
            line,
        }),
        None if on_the_way => Err(Error::Placed {
            key: path.join("."),
            line,
        }),
        None => Ok(()),
    }
}

/// One upstream of code of `kind`, read from `entry`.
fn upstream(kind: Kind, entry: &Fields<'_>) -> Result<Upstream, Error> {
    for (key, _) in entry {
        if !UPSTREAM.contains(key) {
            return Err(Error::Unknown {
                key: format!("upstream.{key}"),
                beneath: "'s upstream",
                known: UPSTREAM_KEYS,
            });
        }
    }
    let value = |key: &str| {
        entry
            .iter()
            .find(|(known, _)| *known == key)
            .map(|(_, value)| *value)
    };
    let field = |key: &str| -> Result<Option<String>, Error> {
        value(key)
            .map(|value| {
                string(value)
                    .map(str::to_owned)
                    .ok_or_else(|| Error::Shape {
                        key: format!("upstream.{key}"),
                        what: "no string",
                    })
            })
            .transpose()
    };
    let required = |key: &str, why: &'static str| -> Result<String, Error> {
        field(key)?.ok_or_else(|| Error::Missing {
            key: format!("upstream.{key}"),
            why,
        })
    };
    let name = required("name", "the upstream's name")?;
    if !is_name(&name) {
        return Err(malformed(
            "name",
            &name,
            "is no name: lower-case letters, digits, `-` and `_`",
        ));
    }
    let source = source(&required("source", "where the upstream is published")?)?;
    let version = required("version", "the release or commit the code comes from")?;
    revision(&source, "version", &version)?;
    let follows = followed(kind, &source, field("follows")?)?;
    if let (Source::CratesIo, Some(followed)) = (&source, &follows)
        && let (Some(taken), Some(now)) = (release(&version), release(followed))
        && now < taken
    {
        return Err(Error::Behind {
            name,
            version,
            follows: followed.clone(),
        });
    }
    let licence = required("licence", "upstream's licence, as an SPDX expression")?;
    if !is_expression(&licence) {
        return Err(malformed(
            "licence",
            &licence,
            "is no SPDX expression: printable ASCII, not empty, no space at either end",
        ));
    }
    let published = published(kind, &source, field("published")?)?;
    let checksum = checksum(kind, &source, published.is_some(), field("checksum")?)?;
    let names = names(
        kind,
        field("title")?,
        field("family")?,
        value("binaries").map(binaries).transpose()?,
    )?;
    let committed = committed(kind, follows.as_deref(), field("committed")?)?;
    Ok(Upstream {
        name,
        source,
        version,
        follows,
        licence,
        published,
        checksum,
        title: names.title,
        family: names.family,
        binaries: names.binaries,
        committed,
    })
}

/// Where an upstream is published, read from its `source`.
fn source(text: &str) -> Result<Source, Error> {
    match text {
        "crates.io" => Ok(Source::CratesIo),
        git if git.starts_with(GIT) && is_url(&git[GIT.len()..]) => {
            Ok(Source::Git(git[GIT.len()..].to_owned()))
        }
        other => Err(malformed(
            "source",
            other,
            "is neither crates.io nor git+https://<host>/<path>, without a commit",
        )),
    }
}

/// Whether `licence` can be an SPDX expression: printable ASCII, not
/// empty, and no space at either end.
fn is_expression(licence: &str) -> bool {
    licence.trim() == licence
        && !licence.is_empty()
        && licence
            .bytes()
            .all(|byte| byte.is_ascii_graphic() || byte == b' ')
}

/// The programs an upstream installs, read from its `binaries`' `value`.
fn binaries(value: &[Token]) -> Result<Vec<String>, Error> {
    strings(value)
        .map(|binaries| binaries.into_iter().map(str::to_owned).collect())
        .ok_or_else(|| Error::Shape {
            key: "upstream.binaries".to_owned(),
            what: "no array of strings",
        })
}

/// The names a ported upstream gives a person, as read.
struct Names {
    /// Its `title`.
    title: Option<String>,
    /// Its `family`.
    family: Option<String>,
    /// Its `binaries`.
    binaries: Vec<String>,
}

/// The names an upstream of code of `kind` gives a person, `title`,
/// `family` and `binaries` the values said: a ported upstream says its
/// title and its binaries -- an empty list where it installs none -- and
/// its family where it has one; no other kind says any.
fn names(
    kind: Kind,
    title: Option<String>,
    family: Option<String>,
    binaries: Option<Vec<String>>,
) -> Result<Names, Error> {
    if kind != Kind::Ported {
        let said = [
            ("title", title.is_some()),
            ("family", family.is_some()),
            ("binaries", binaries.is_some()),
        ];
        return match said.into_iter().find(|(_, said)| *said) {
            Some((key, _)) => Err(Error::Unwanted {
                key: format!("upstream.{key}"),
                kind,
                why: "only a ported upstream names itself as a person meets it",
            }),
            None => Ok(Names {
                title: None,
                family: None,
                binaries: Vec::new(),
            }),
        };
    }
    let title = title.ok_or_else(|| Error::Missing {
        key: "upstream.title".to_owned(),
        why: "a ported upstream names itself as a person meets it, in the about text",
    })?;
    for (key, value) in [("title", Some(&title)), ("family", family.as_ref())] {
        if let Some(value) = value
            && !is_said(value)
        {
            return Err(malformed(
                key,
                value,
                "is no name a person reads: not empty, no space at either end, no control \
                 character",
            ));
        }
    }
    let binaries = binaries.ok_or_else(|| Error::Missing {
        key: "upstream.binaries".to_owned(),
        why: "a ported upstream names the programs it installs, `[]` where it installs none",
    })?;
    for (index, binary) in binaries.iter().enumerate() {
        if !is_program(binary) {
            return Err(malformed(
                "binaries",
                binary,
                "is no program's name: ASCII letters, digits, `.`, `-`, `_` and `+`",
            ));
        }
        if binaries[..index].contains(binary) {
            return Err(Error::Twice(format!("upstream.binaries {binary:?}")));
        }
    }
    Ok(Names {
        title: Some(title),
        family,
        binaries,
    })
}

/// The day the commit code of `kind` follows was committed, `follows` the
/// value of `follows` and `said` that of `committed`: a ported upstream
/// followed at a commit, named in full, says it; one followed at a release
/// says none, and its release holds no run of hexadecimal digits a person
/// would read as a commit; no other kind says one.
fn committed(
    kind: Kind,
    follows: Option<&str>,
    said: Option<String>,
) -> Result<Option<String>, Error> {
    let Some(follows) = follows.filter(|_| kind == Kind::Ported) else {
        return match said {
            Some(_) => Err(Error::Unwanted {
                key: "upstream.committed".to_owned(),
                kind,
                why: "only a ported upstream followed at a commit says the day it was committed",
            }),
            None => Ok(None),
        };
    };
    // A commit is said by its digits alone, and never by fewer than a run a
    // person would read as one: a short release of digits alone, `46`, is a
    // release.
    let commit =
        follows.len() >= COMMIT_DIGITS && follows.bytes().all(|byte| byte.is_ascii_hexdigit());
    match (commit, said) {
        (true, _) if !is_commit(follows) => Err(malformed(
            "follows",
            follows,
            "is no commit named in full: 40 lower-case hexadecimal digits, or 64",
        )),
        (true, Some(day)) if is_day(&day) => Ok(Some(day)),
        (true, Some(day)) => Err(malformed(
            "committed",
            &day,
            "is no day: YYYY-MM-DD, a day of the calendar",
        )),
        (true, None) => Err(Error::Missing {
            key: "upstream.committed".to_owned(),
            why: "a commit followed is shown by the day it was committed, never by its digits",
        }),
        (false, _) if longest_hexadecimal_run(follows) >= COMMIT_DIGITS => Err(malformed(
            "follows",
            follows,
            "is no release a person reads: it holds seven or more hexadecimal digits in a row, \
             which read as a commit",
        )),
        (false, Some(_)) => Err(Error::Unwanted {
            key: "upstream.committed".to_owned(),
            kind,
            why: "a release followed is shown by its tag; only a commit followed says its day",
        }),
        (false, None) => Ok(None),
    }
}

/// The crates.io release nearest below the commit code of `kind` from
/// `source` follows, `said` the value of `published`: an adopted Git
/// upstream's alone, and only one that publishes its crate there.
fn published(kind: Kind, source: &Source, said: Option<String>) -> Result<Option<String>, Error> {
    match (kind, source, said) {
        (Kind::Adopted, Source::Git(_), Some(release)) => {
            revision(&Source::CratesIo, "published", &release)?;
            Ok(Some(release))
        }
        (_, _, Some(_)) => Err(Error::Unwanted {
            key: "upstream.published".to_owned(),
            kind,
            why: "only an adopted Git upstream names the crates.io release nearest below the \
                  commit it follows",
        }),
        (_, _, None) => Ok(None),
    }
}

/// The release or commit code of `kind` from `source` follows, `said` the
/// value of `follows`: adopted and ported code says one, and no other kind
/// does.
fn followed(kind: Kind, source: &Source, said: Option<String>) -> Result<Option<String>, Error> {
    match (kind.follows_upstream(), said) {
        (true, Some(follows)) => {
            revision(source, "follows", &follows)?;
            Ok(Some(follows))
        }
        (true, None) => Err(Error::Missing {
            key: "upstream.follows".to_owned(),
            why: "adopted and ported code says the release or commit it follows now",
        }),
        (false, Some(_)) => Err(Error::Unwanted {
            key: "upstream.follows".to_owned(),
            kind,
            why: "only adopted and ported code follows its upstream",
        }),
        (false, None) => Ok(None),
    }
}

/// The SHA-256 of the `.crate` an advisory's lock names for code of `kind`
/// from `source`, `said` the value of `checksum`: an adopted crates.io
/// upstream's, of the release followed, and an adopted Git upstream's that
/// names a release as `published`, of that release; no other's.
fn checksum(
    kind: Kind,
    source: &Source,
    published: bool,
    said: Option<String>,
) -> Result<Option<String>, Error> {
    let locked = kind == Kind::Adopted && (*source == Source::CratesIo || published);
    match (locked, said) {
        (true, Some(checksum)) if is_sha256(&checksum) => Ok(Some(checksum)),
        (true, Some(checksum)) => Err(malformed(
            "checksum",
            &checksum,
            "is no SHA-256: 64 lower-case hexadecimal digits",
        )),
        (true, None) => Err(Error::Missing {
            key: "upstream.checksum".to_owned(),
            why: "an adopted crates.io release is named by its .crate's SHA-256, as a lock names it",
        }),
        (false, Some(_)) => Err(Error::Unwanted {
            key: "upstream.checksum".to_owned(),
            kind,
            why: "only an adopted upstream with a crates.io release, followed or published, has a \
                  .crate a lock names",
        }),
        (false, None) => Ok(None),
    }
}

/// The error of `upstream.<key> = value`, out of its form.
fn malformed(key: &str, value: &str, why: &'static str) -> Error {
    Error::Malformed {
        key: format!("upstream.{key}"),
        value: value.to_owned(),
        why,
    }
}

/// `value` of `upstream.<key>`, held to the form of a version of `source`:
/// a release of three numbers on crates.io; a tag or a commit of a Git
/// repository.
fn revision(source: &Source, key: &str, value: &str) -> Result<(), Error> {
    match source {
        Source::CratesIo if release(value).is_some() => Ok(()),
        Source::CratesIo => Err(malformed(
            key,
            value,
            "is no release of crates.io's: three numbers, no pre-release",
        )),
        Source::Git(_)
            if !value.is_empty()
                && value.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_')
                }) =>
        {
            Ok(())
        }
        Source::Git(_) => Err(malformed(
            key,
            value,
            "is no tag or commit: ASCII letters, digits, `.`, `-` and `_`",
        )),
    }
}

/// A release's three numbers, or `None` for a pre-release or for what is no
/// release at all.
#[must_use]
fn release(text: &str) -> Option<(u64, u64, u64)> {
    let number = |part: &str| {
        (!part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
            .then(|| part.parse::<u64>().ok())
            .flatten()
    };
    match text.split('.').map(number).collect::<Vec<_>>()[..] {
        [Some(major), Some(minor), Some(patch)] => Some((major, minor, patch)),
        _ => None,
    }
}

/// Whether `text` is an upstream's name.
fn is_name(text: &str) -> bool {
    !text.is_empty()
        && text.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
}

/// Whether `text` is a name a person reads: not empty, no white space at
/// either end, and no control character.
fn is_said(text: &str) -> bool {
    !text.is_empty() && text.trim() == text && !text.chars().any(char::is_control)
}

/// Whether `text` is a program's name as a person runs it.
fn is_program(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'+'))
}

/// Whether `text` names a Git commit in full: SHA-1's 40 lower-case
/// hexadecimal digits, or SHA-256's 64.
fn is_commit(text: &str) -> bool {
    matches!(text.len(), 40 | 64)
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// The most hexadecimal digits `text` holds in a row.
fn longest_hexadecimal_run(text: &str) -> usize {
    text.split(|character: char| !character.is_ascii_hexdigit())
        .map(str::len)
        .max()
        .unwrap_or_default()
}

/// Whether `text` is a day of the calendar, `YYYY-MM-DD`, as ISO 8601
/// writes it.
fn is_day(text: &str) -> bool {
    let bytes = text.as_bytes();
    let shaped = bytes.len() == 10
        && bytes.iter().enumerate().all(|(at, byte)| match at {
            4 | 7 => *byte == b'-',
            _ => byte.is_ascii_digit(),
        });
    if !shaped {
        return false;
    }
    let number = |from: usize, to: usize| text[from..to].parse::<u32>().unwrap_or_default();
    let (year, month, day) = (number(0, 4), number(5, 7), number(8, 10));
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=days).contains(&day)
}

/// Whether `text` is a repository's URL: `https://`, a host, a path, no
/// commit, no `.git`.
fn is_url(text: &str) -> bool {
    text.strip_prefix("https://")
        .and_then(|rest| rest.split_once('/'))
        .is_some_and(|(host, path)| {
            !host.is_empty()
                && !path.is_empty()
                && !std::path::Path::new(path)
                    .extension()
                    .is_some_and(|extension| extension.eq_ignore_ascii_case("git"))
                && !path.ends_with('/')
                && text.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric()
                        || matches!(byte, b':' | b'/' | b'.' | b'-' | b'_' | b'~')
                })
        })
}

/// Whether `text` is a SHA-256 as `sha256sum` writes one.
#[must_use]
pub fn is_sha256(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Why a build script cannot state the upstream an app ports.
#[derive(Debug, thiserror::Error)]
pub enum Unstated {
    /// The app's manifest cannot be read.
    #[error(transparent)]
    Unread(#[from] Unread),
    /// The app's manifest declares no origin that can be read.
    #[error("{} declares no origin that can be read", manifest.display())]
    Undeclared {
        /// The manifest.
        manifest: std::path::PathBuf,
        /// Why.
        #[source]
        error: Error,
    },
    /// The app's manifest declares another origin than a port of one
    /// upstream.
    #[error(
        "{} declares {kind} code of {count} upstreams, not a port of one: an app's about text names the one project it ports",
        manifest.display()
    )]
    Unported {
        /// The manifest.
        manifest: std::path::PathBuf,
        /// The kind it declares.
        kind: Kind,
        /// How many upstreams it declares.
        count: usize,
    },
}

/// What a build script says to Cargo of the one upstream the app whose
/// manifest is at `manifest` ports: that it runs again when the manifest
/// changes, and the upstream's [`TITLE`], [`RELEASE`] or [`DAY`] -- the
/// other empty -- and [`LICENCE`] as variables of the crate it builds, from
/// which the app's model makes its origin a constant.
///
/// # Errors
///
/// [`Unstated`]: a manifest that cannot be read, declares no origin that
/// can be read, or one other than a port of one upstream.
pub fn stated(manifest: &Path) -> Result<[String; 5], Unstated> {
    let text = std::fs::read_to_string(manifest).map_err(|source| Unread {
        path: manifest.to_owned(),
        source,
    })?;
    let origin = read(&text).map_err(|error| Unstated::Undeclared {
        manifest: manifest.to_owned(),
        error,
    })?;
    let (Kind::Ported, [upstream]) = (origin.kind(), origin.upstreams()) else {
        return Err(Unstated::Unported {
            manifest: manifest.to_owned(),
            kind: origin.kind(),
            count: origin.upstreams().len(),
        });
    };
    Ok(directives(manifest, upstream))
}

/// The directives of [`stated`] for `upstream`, ported and so whole, of the
/// manifest at `manifest`.
fn directives(manifest: &Path, upstream: &Upstream) -> [String; 5] {
    let (release, day) = match upstream.committed() {
        Some(day) => ("", day),
        None => (upstream.follows().unwrap_or_default(), ""),
    };
    [
        format!("cargo:rerun-if-changed={}", manifest.display()),
        format!(
            "cargo:rustc-env={TITLE}={}",
            upstream.title().unwrap_or_default()
        ),
        format!("cargo:rustc-env={RELEASE}={release}"),
        format!("cargo:rustc-env={DAY}={day}"),
        format!("cargo:rustc-env={LICENCE}={}", upstream.licence()),
    ]
}

#[cfg(test)]
mod tests;
