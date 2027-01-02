// SPDX-License-Identifier: Apache-2.0

//! A crate's origin as its manifest declares it, read by the workspace's one
//! typed reader of it: `[package.metadata.atomos.origin]`, its `kind`, and
//! for every kind but `own` the `[[package.metadata.atomos.origin.upstream]]`
//! it comes from (CONTRIBUTING §5d rule 47) -- on the one reading of TOML
//! this crate's reader of a manifest is made on too ([`crate::document`]).
//!
//! The reader is the declaration's only constructor: an [`Origin`] that
//! exists is whole. A manifest TOML does not read, a manifest without the
//! table, a key the table does not have, a kind of no name below and a
//! field a kind does not take are each the reader's error, never a value
//! read past.
//!
//! Every reading of what atomos's code came from reads the manifests with
//! it: the repository's rule of origins, C-ORIGIN-1, which holds each
//! declaration to the crate's `ATTRIBUTION.md` and to the upstream files
//! kept (`atomos-conformance`); the register of adopted code the CI's
//! driver judges the advisories of; and the upstream watch, which reads
//! each upstream at the point the declaration says it is followed at
//! (decision 0125 §6). One reader, so that what one of them takes as an
//! origin no other reads otherwise (§5d rule 28).

use std::fmt;

use atomos_uri::Reference;
use toml::de::{DeTable, DeValue};

use crate::document::{Read, entry};

/// This reader's own source and the reading of TOML it reads with, each by
/// its path in the workspace and as a program was built from it: a program
/// that derives the register of adopted code from the manifests holds
/// them, to say whether a checkout's reader is the one it was built from
/// (`atomos_ci::schedule::CODE`).
pub const SOURCES: [(&str, &[u8]); 2] = [
    (
        "crates/atomos-cargo-workspace/src/origin.rs",
        include_bytes!("origin.rs"),
    ),
    (
        "crates/atomos-cargo-workspace/src/document.rs",
        include_bytes!("document.rs"),
    ),
];

/// The table of a manifest the origin is declared in.
pub const TABLE: &str = "package.metadata.atomos.origin";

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

    /// The crates.io release an advisory's lock names, with its `.crate`'s
    /// SHA-256 ([`Upstream::checksum`]): an adopted crates.io upstream's
    /// release followed, an adopted Git upstream's release
    /// [`Upstream::published`]; none of an upstream with no such release.
    /// The release the advisories against the code are judged by, and whose
    /// index entry a build machine keeps -- the register of adopted code and
    /// the tree's pins each derive their rows by it alone.
    #[must_use]
    pub fn released(&self) -> Option<(&str, &str)> {
        let checksum = self.checksum()?;
        let release = self.published().or(self.follows())?;
        Some((release, checksum))
    }
}

impl fmt::Display for Upstream {
    /// Every field the declaration says: `rustix 1.1.6 of crates.io,
    /// following 1.1.7, under MIT, its .crate's SHA-256 <digest>`, and of a
    /// Git upstream that publishes its crate, `published on crates.io as
    /// 0.7.0` before the checksum.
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

atomos_error::error! {
    /// Why a manifest declares no origin that can be read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// The manifest is no TOML: the first refusal of TOML's grammar, by its
        /// line, as this crate's reader of a manifest says it. A number out of
        /// its range is none: the document keeps it as written, and §5's rule
        /// of manifests refuses it.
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
            /// The key, as a path from the manifest's top.
            key: String,
            /// What it should be.
            what: &'static str,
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
        /// Two upstreams of one name.
        #[error("{0} is declared twice")]
        Twice(String),
    }
}

/// The keys of the origin's table.
const ORIGIN_KEYS: &str = "kind and upstream";

/// The keys of an upstream's table.
const UPSTREAM_KEYS: &str = "checksum, follows, licence, name, published, source and version";

/// The prefix of a Git source.
const GIT: &str = "git+";

/// The origin the member manifest `manifest` declares.
///
/// # Errors
///
/// [`Error`]: a manifest that is no TOML, no declaration, or one that is not
/// whole or not in its form.
pub fn read(manifest: &str) -> Result<Origin, Error> {
    let read = Read::of(manifest);
    if let Some(refused) = read.error(manifest) {
        return Err(Error::Toml(refused));
    }
    let mut table = &read.root;
    for key in TABLE.split('.') {
        let (_, value) = entry(table, key).ok_or(Error::Absent)?;
        let DeValue::Table(inner) = value.get_ref() else {
            return Err(Error::Shape {
                key: key.to_owned(),
                what: "no table",
            });
        };
        table = inner;
    }
    if let Some((key, _)) = table
        .iter()
        .find(|(key, _)| !["kind", "upstream"].contains(&key.get_ref().as_ref()))
    {
        return Err(Error::Unknown {
            key: key.get_ref().to_string(),
            beneath: "",
            known: ORIGIN_KEYS,
        });
    }
    let kind = match entry(table, "kind") {
        None => {
            return Err(Error::Missing {
                key: "kind".to_owned(),
                why: "the origin's kind",
            });
        }
        Some((_, value)) => {
            let name = value.get_ref().as_str().ok_or_else(|| Error::Shape {
                key: "kind".to_owned(),
                what: "no string",
            })?;
            Kind::ALL
                .into_iter()
                .find(|kind| kind.word() == name)
                .ok_or_else(|| Error::Kind(name.to_owned()))?
        }
    };
    let declared: Vec<&DeTable<'_>> = match entry(table, "upstream") {
        None => Vec::new(),
        Some((_, value)) => match value.get_ref() {
            DeValue::Array(items) => items
                .iter()
                .map(|item| match item.get_ref() {
                    DeValue::Table(upstream) => Some(upstream),
                    _ => None,
                })
                .collect::<Option<Vec<_>>>(),
            _ => None,
        }
        .ok_or_else(|| Error::Shape {
            key: "upstream".to_owned(),
            what: "no array of tables",
        })?,
    };
    if kind == Kind::Own && !declared.is_empty() {
        return Err(Error::Unwanted {
            key: "upstream".to_owned(),
            kind,
            why: "atomos's own code comes from no upstream",
        });
    }
    if kind != Kind::Own && declared.is_empty() {
        return Err(Error::Missing {
            key: "upstream".to_owned(),
            why: "code of every kind but own names where it comes from",
        });
    }
    let mut upstreams: Vec<Upstream> = Vec::with_capacity(declared.len());
    for entry in declared {
        let upstream = upstream(kind, entry)?;
        if upstreams.iter().any(|known| known.name == upstream.name) {
            return Err(Error::Twice(upstream.name));
        }
        upstreams.push(upstream);
    }
    Ok(Origin { kind, upstreams })
}

/// One upstream of code of `kind`, read from its `table`.
fn upstream(kind: Kind, table: &DeTable<'_>) -> Result<Upstream, Error> {
    for (key, _) in table {
        let key = key.get_ref();
        if ![
            "checksum",
            "follows",
            "licence",
            "name",
            "published",
            "source",
            "version",
        ]
        .contains(&key.as_ref())
        {
            return Err(Error::Unknown {
                key: format!("upstream.{key}"),
                beneath: "'s upstream",
                known: UPSTREAM_KEYS,
            });
        }
    }
    let field = |key: &str| -> Result<Option<String>, Error> {
        entry(table, key)
            .map(|(_, value)| {
                value
                    .get_ref()
                    .as_str()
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
    let source = match required("source", "where the upstream is published")?.as_str() {
        "crates.io" => Source::CratesIo,
        git if git.starts_with(GIT) && is_url(&git[GIT.len()..]) => {
            Source::Git(git[GIT.len()..].to_owned())
        }
        other => {
            return Err(malformed(
                "source",
                other,
                "is neither crates.io nor git+https://<host>/<path>, without a commit",
            ));
        }
    };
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
    if licence.trim() != licence || licence.is_empty() || !licence.is_ascii() {
        return Err(malformed(
            "licence",
            &licence,
            "is no SPDX expression: ASCII, not empty, no space at either end",
        ));
    }
    let published = published(kind, &source, field("published")?)?;
    let checksum = checksum(kind, &source, published.is_some(), field("checksum")?)?;
    Ok(Upstream {
        name,
        source,
        version,
        follows,
        licence,
        published,
        checksum,
    })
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

/// Whether `text` is a repository's URL: an `https` URI read by the one
/// reader of URI references (RFC 3986), of a host and a path, without a
/// user, a query or a fragment -- no commit -- its path of letters, digits
/// and `/._~-` alone, not ending in `/` or `.git`.
fn is_url(text: &str) -> bool {
    Reference::read(text).is_ok_and(|url| {
        let path = url.path();
        url.scheme() == Some("https")
            && url.authority().is_some_and(|authority| {
                authority.userinfo().is_none() && authority.host().is_some()
            })
            && url.query().is_none()
            && url.fragment().is_none()
            && !path.is_empty()
            && !path.ends_with('/')
            && !std::path::Path::new(path)
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("git"))
            && path.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'-' | b'_' | b'~')
            })
    })
}

/// Whether `text` is a SHA-256 as `sha256sum` writes one: the form of an
/// upstream's `checksum`, and of every file kept of an adopted upstream
/// (`ci/adopted/`).
#[must_use]
pub fn is_sha256(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use proptest::prelude::*;

    use super::{Error, Kind, Origin, Source, read};

    /// The manifest `body` beneath its package's name.
    fn manifest(body: &str) -> String {
        format!("[package]\nname = \"atomos-a\"\n\n{body}")
    }

    /// An upstream table of `fields`.
    fn upstream(fields: &str) -> String {
        format!(
            "[package.metadata.atomos.origin]\nkind = \"KIND\"\n\n[[package.metadata.atomos.origin.upstream]]\n{fields}"
        )
    }

    /// What `read` makes of a declaration of `kind` with the upstream
    /// `fields`.
    fn of(kind: Kind, fields: &str) -> Result<super::Origin, Error> {
        read(&manifest(&upstream(fields).replacen(
            "KIND",
            kind.word(),
            1,
        )))
    }

    /// The fields of a whole crates.io upstream of adopted code.
    const CRATES_IO: &str = "checksum = \"0000000000000000000000000000000000000000000000000000000000000000\"\nfollows = \"1.1.7\"\nlicence = \"MIT\"\nname = \"rustix\"\nsource = \"crates.io\"\nversion = \"1.1.6\"\n";

    /// The fields of a whole Git upstream of ported code.
    const GIT: &str = "follows = \"119761e55a61\"\nlicence = \"GPL-2.0-or-later\"\nname = \"gnome-shell\"\nsource = \"git+https://gitlab.gnome.org/GNOME/gnome-shell\"\nversion = \"48.7\"\n";

    /// The fields of a whole Git upstream of studied or generated code.
    const READ: &str = "licence = \"GPL-2.0-or-later\"\nname = \"gnome-shell\"\nsource = \"git+https://gitlab.gnome.org/GNOME/gnome-shell\"\nversion = \"48.7\"\n";

    /// Verifies: REQ-CI-634 (CONTRIBUTING §5d rule 47: every crate
    /// declares its kind). Technique: partition, one case a kind.
    /// Oracle: specification.
    #[test]
    fn each_kind_is_read_with_the_fields_it_takes() {
        let own = read(&manifest(
            "[package.metadata.atomos.origin]\nkind = \"own\"\n",
        ))
        .expect("own");
        assert_eq!((own.kind(), own.upstreams().len()), (Kind::Own, 0));
        let adopted = of(Kind::Adopted, CRATES_IO).expect("adopted");
        let rustix = &adopted.upstreams()[0];
        assert_eq!(
            (
                adopted.kind(),
                rustix.name(),
                rustix.source(),
                rustix.version(),
                rustix.follows(),
                rustix.licence(),
                rustix.checksum().map(str::len)
            ),
            (
                Kind::Adopted,
                "rustix",
                &Source::CratesIo,
                "1.1.6",
                Some("1.1.7"),
                "MIT",
                Some(64)
            )
        );
        let ported = of(Kind::Ported, GIT).expect("ported");
        assert_eq!(
            (
                ported.upstreams()[0].source(),
                ported.upstreams()[0].follows()
            ),
            (
                &Source::Git("https://gitlab.gnome.org/GNOME/gnome-shell".to_owned()),
                Some("119761e55a61")
            )
        );
        assert_eq!(
            (rustix.to_string(), ported.upstreams()[0].to_string()),
            (
                format!(
                    "rustix 1.1.6 of crates.io, following 1.1.7, under MIT, its .crate's SHA-256 {}",
                    "0".repeat(64)
                ),
                "gnome-shell 48.7 of git+https://gitlab.gnome.org/GNOME/gnome-shell, following \
                 119761e55a61, under GPL-2.0-or-later"
                    .to_owned()
            )
        );
        assert_eq!(
            of(Kind::Studied, READ).expect("studied").upstreams()[0].to_string(),
            "gnome-shell 48.7 of git+https://gitlab.gnome.org/GNOME/gnome-shell, under GPL-2.0-or-later"
        );
        for kind in [Kind::Studied, Kind::Generated] {
            let read = of(kind, &GIT.replace("follows = \"119761e55a61\"\n", "")).expect("read");
            assert_eq!((read.kind(), read.upstreams()[0].follows()), (kind, None));
        }
    }

    /// Verifies: REQ-CI-634. Technique: partition, a field missing
    /// for each kind that asks for it. Oracle: specification (the kinds'
    /// fields, CONTRIBUTING §5d rule 47).
    #[test]
    fn a_field_its_kind_asks_for_and_misses_is_the_reader_s_error() {
        for (kind, fields, missing) in [
            (Kind::Adopted, CRATES_IO, "name"),
            (Kind::Adopted, CRATES_IO, "source"),
            (Kind::Adopted, CRATES_IO, "version"),
            (Kind::Adopted, CRATES_IO, "follows"),
            (Kind::Adopted, CRATES_IO, "licence"),
            (Kind::Adopted, CRATES_IO, "checksum"),
            (Kind::Ported, GIT, "follows"),
            (Kind::Ported, GIT, "licence"),
            (Kind::Studied, READ, "name"),
            (Kind::Studied, READ, "licence"),
            (Kind::Generated, READ, "source"),
            (Kind::Generated, READ, "version"),
        ] {
            let mut without = fields
                .lines()
                .filter(|line| !line.starts_with(&format!("{missing} =")))
                .collect::<Vec<_>>()
                .join("\n");
            without.push('\n');
            assert_eq!(
                of(kind, &without).map(|_| ()),
                Err(Error::Missing {
                    key: format!("upstream.{missing}"),
                    why: match missing {
                        "name" => "the upstream's name",
                        "source" => "where the upstream is published",
                        "version" => "the release or commit the code comes from",
                        "follows" =>
                            "adopted and ported code says the release or commit it follows now",
                        "licence" => "upstream's licence, as an SPDX expression",
                        _ =>
                            "an adopted crates.io release is named by its .crate's SHA-256, as a lock names it",
                    },
                }),
                "{kind} without {missing}"
            );
        }
        assert_eq!(
            read(&manifest(
                "[package.metadata.atomos.origin]\nkind = \"ported\"\n"
            )),
            Err(Error::Missing {
                key: "upstream".to_owned(),
                why: "code of every kind but own names where it comes from",
            })
        );
        assert_eq!(
            read(&manifest("[package.metadata.atomos.origin]\n")),
            Err(Error::Missing {
                key: "kind".to_owned(),
                why: "the origin's kind",
            })
        );
        assert_eq!(read(&manifest("")), Err(Error::Absent));
        assert!(matches!(
            read("[package]\nname = \"a\"\n[package\n"),
            Err(Error::Toml(refused)) if refused.line() == 3
        ));
        // A number out of its range is TOML's grammar all the same: the
        // document keeps it as written, and the origin beside it is read.
        assert_eq!(
            read(&manifest(
                "[package.metadata]\ncount = 9223372036854775808\n\n\
                 [package.metadata.atomos.origin]\nkind = \"own\"\n"
            ))
            .map(|origin| origin.kind()),
            Ok(Kind::Own)
        );
        assert_eq!(
            read(&manifest("[package.metadata.deb]\nassets = []\n")),
            Err(Error::Absent)
        );
    }

    /// Verifies: REQ-CI-634. Technique: partition, a field a kind
    /// does not take. Oracle: specification.
    #[test]
    fn a_field_its_kind_does_not_take_is_the_reader_s_error() {
        assert!(matches!(
            read(&manifest(&format!("[package.metadata.atomos.origin]\nkind = \"own\"\n\n[[package.metadata.atomos.origin.upstream]]\n{GIT}"))),
            Err(Error::Unwanted { key, kind: Kind::Own, .. }) if key == "upstream"
        ));
        assert!(matches!(
            of(Kind::Studied, GIT),
            Err(Error::Unwanted { key, kind: Kind::Studied, .. }) if key == "upstream.follows"
        ));
        assert!(matches!(
            of(Kind::Ported, &format!("{GIT}checksum = \"{}\"\n", "0".repeat(64))),
            Err(Error::Unwanted { key, kind: Kind::Ported, .. }) if key == "upstream.checksum"
        ));
        let git_adopted = GIT.replace("gnome-shell\"\n", "smithay\"\n");
        assert!(matches!(
            of(Kind::Adopted, &format!("{git_adopted}checksum = \"{}\"\n", "0".repeat(64))),
            Err(Error::Unwanted { key, kind: Kind::Adopted, .. }) if key == "upstream.checksum"
        ));
        assert!(
            of(Kind::Adopted, &git_adopted).is_ok(),
            "a Git upstream of adopted code has no checksum"
        );
        assert!(matches!(
            of(Kind::Adopted, &format!("{CRATES_IO}published = \"1.1.7\"\n")),
            Err(Error::Unwanted { key, kind: Kind::Adopted, .. }) if key == "upstream.published"
        ));
        assert!(matches!(
            of(Kind::Ported, &format!("{GIT}published = \"48.7.0\"\n")),
            Err(Error::Unwanted { key, kind: Kind::Ported, .. }) if key == "upstream.published"
        ));
    }

    /// Verifies: REQ-CI-634 (an adopted Git upstream judged by the
    /// crates.io release nearest below the commit it follows). Technique:
    /// partition, the release named with and without its checksum, and out
    /// of its form. Oracle: specification (CONTRIBUTING §5d rule 47: a lock
    /// names a release by its .crate's SHA-256).
    #[test]
    fn an_adopted_git_upstream_names_its_published_release_with_its_checksum() {
        let release = |published: &str| {
            format!(
                "follows = \"c1328901\"\nlicence = \"MIT\"\nname = \"smithay\"\npublished = \
                 \"{published}\"\nsource = \"git+https://github.com/Smithay/smithay\"\nversion = \
                 \"c1328901\"\n"
            )
        };
        let smithay = release("0.7.0");
        let digest = "0".repeat(64);
        let whole = of(
            Kind::Adopted,
            &format!("{smithay}checksum = \"{digest}\"\n"),
        )
        .expect("published with its checksum");
        let upstream = &whole.upstreams()[0];
        assert_eq!(
            (
                upstream.published(),
                upstream.checksum(),
                upstream.to_string()
            ),
            (
                Some("0.7.0"),
                Some(digest.as_str()),
                format!(
                    "smithay c1328901 of git+https://github.com/Smithay/smithay, following \
                     c1328901, under MIT, published on crates.io as 0.7.0, its .crate's SHA-256 \
                     {digest}"
                )
            )
        );
        assert!(matches!(
            of(Kind::Adopted, &smithay),
            Err(Error::Missing { key, .. }) if key == "upstream.checksum"
        ));
        assert!(matches!(
            of(
                Kind::Adopted,
                &format!("{}checksum = \"{digest}\"\n", release("v0.7.0"))
            ),
            Err(Error::Malformed { key, .. }) if key == "upstream.published"
        ));
    }

    /// Verifies: REQ-CI-634 (the release an advisory's lock names). Technique:
    /// partition, an adopted crates.io upstream, an adopted Git upstream with
    /// a published release and one without, and ported code. Oracle:
    /// specification (CONTRIBUTING §5d rule 47: the release followed, or the
    /// one published below the commit followed, by its .crate's SHA-256).
    #[test]
    fn the_release_a_lock_names_is_the_followed_or_the_published_one() {
        let digest = "1".repeat(64);
        let released = |kind: Kind, fields: &str| {
            let origin = of(kind, fields).expect("read");
            origin.upstreams()[0]
                .released()
                .map(|(release, checksum)| (release.to_owned(), checksum.to_owned()))
        };
        assert_eq!(
            released(Kind::Adopted, CRATES_IO),
            Some(("1.1.7".to_owned(), "0".repeat(64)))
        );
        let git_adopted = GIT.replace("gnome-shell\"\n", "smithay\"\n");
        assert_eq!(
            released(
                Kind::Adopted,
                &format!("{git_adopted}published = \"0.7.0\"\nchecksum = \"{digest}\"\n")
            ),
            Some(("0.7.0".to_owned(), digest))
        );
        assert_eq!(released(Kind::Adopted, &git_adopted), None);
        assert_eq!(released(Kind::Ported, GIT), None);
    }

    /// Verifies: REQ-CI-634. Technique: partition, an unknown kind,
    /// an unknown key in each table, a value of the wrong type. Oracle:
    /// specification.
    #[test]
    fn an_unknown_kind_or_key_is_the_reader_s_error() {
        assert_eq!(
            read(&manifest(
                "[package.metadata.atomos.origin]\nkind = \"forked\"\n"
            )),
            Err(Error::Kind("forked".to_owned()))
        );
        assert!(matches!(
            read(&manifest("[package.metadata.atomos.origin]\nkind = \"own\"\nwhy = \"x\"\n")),
            Err(Error::Unknown { key, .. }) if key == "why"
        ));
        assert!(matches!(
            of(Kind::Ported, &format!("{GIT}commit = \"x\"\n")),
            Err(Error::Unknown { key, .. }) if key == "upstream.commit"
        ));
        assert!(matches!(
            read(&manifest("[package.metadata.atomos.origin]\nkind = 1\n")),
            Err(Error::Shape { key, .. }) if key == "kind"
        ));
        assert!(matches!(
            read(&manifest("[package.metadata.atomos]\norigin = \"own\"\n")),
            Err(Error::Shape { key, .. }) if key == "origin"
        ));
        assert!(matches!(
            read(&manifest("[package.metadata.atomos.origin]\nkind = \"ported\"\nupstream = \"gnome-shell\"\n")),
            Err(Error::Shape { key, .. }) if key == "upstream"
        ));
        // An array whose items are not all tables: none of it, and no item
        // of it passed over.
        for items in [
            "[1]".to_owned(),
            format!("[{{ {} }}, \"junk\"]", GIT.trim_end().replace('\n', ", ")),
        ] {
            assert!(
                matches!(
                    read(&manifest(&format!(
                        "[package.metadata.atomos.origin]\nkind = \"ported\"\nupstream = {items}\n"
                    ))),
                    Err(Error::Shape { ref key, .. }) if key == "upstream"
                ),
                "{items}"
            );
        }
        assert!(matches!(
            of(Kind::Ported, &GIT.replace("version = \"48.7\"", "version = 48")),
            Err(Error::Shape { key, .. }) if key == "upstream.version"
        ));
    }

    /// Verifies: REQ-CI-634. Technique: partition and boundary, the
    /// forms of a source and of its versions. Oracle: specification (a
    /// crates.io release is three numbers; a Git source is a URL without a
    /// commit, its versions tags or commits).
    #[test]
    fn a_source_and_its_versions_are_held_to_their_forms() {
        for (field, wrong) in [
            ("source = \"crates.io\"", "source = \"github\""),
            (
                "source = \"crates.io\"",
                "source = \"git+https://github.com/bytecodealliance/rustix#abc\"",
            ),
            (
                "source = \"crates.io\"",
                "source = \"git+https://github.com/bytecodealliance/rustix.git\"",
            ),
            (
                "source = \"crates.io\"",
                "source = \"git+http://github.com/bytecodealliance/rustix\"",
            ),
            ("version = \"1.1.6\"", "version = \"1.1\""),
            ("version = \"1.1.6\"", "version = \"1.1.6-rc.1\""),
            ("follows = \"1.1.7\"", "follows = \"v1.1.7\""),
            ("name = \"rustix\"", "name = \"Rustix\""),
            ("licence = \"MIT\"", "licence = \" MIT\""),
            (
                "checksum = \"0000000000000000000000000000000000000000000000000000000000000000\"",
                "checksum = \"00\"",
            ),
        ] {
            assert!(
                matches!(
                    of(Kind::Adopted, &CRATES_IO.replace(field, wrong)),
                    Err(Error::Malformed { .. })
                ),
                "{wrong}"
            );
        }
        assert!(matches!(
            of(
                Kind::Ported,
                &GIT.replace("version = \"48.7\"", "version = \"48 7\"")
            ),
            Err(Error::Malformed { .. })
        ));
        // A repository's URL read by RFC 3986's grammar: a user, a query, an
        // escape, an IPv6 literal left open refused; a host that is an IPv6
        // address in its brackets read as one, and taken.
        for wrong in [
            "git+https://token@gitlab.gnome.org/GNOME/gnome-shell",
            "git+https://gitlab.gnome.org/GNOME/gnome-shell?rev=1",
            "git+https://gitlab.gnome.org/GNOME/gnome%2Dshell",
            "git+https://[2001:db8::1/GNOME/gnome-shell",
            "git+https://gitlab.gnome.org/",
        ] {
            assert!(
                matches!(
                    of(
                        Kind::Ported,
                        &GIT.replace("git+https://gitlab.gnome.org/GNOME/gnome-shell", wrong)
                    ),
                    Err(Error::Malformed { .. })
                ),
                "{wrong}"
            );
        }
        assert!(
            of(
                Kind::Ported,
                &GIT.replace("gitlab.gnome.org", "[2001:db8::1]:8443")
            )
            .is_ok()
        );
        assert_eq!(
            of(
                Kind::Adopted,
                &CRATES_IO.replace("follows = \"1.1.7\"", "follows = \"1.1.5\"")
            ),
            Err(Error::Behind {
                name: "rustix".to_owned(),
                version: "1.1.6".to_owned(),
                follows: "1.1.5".to_owned(),
            })
        );
        assert!(
            of(
                Kind::Adopted,
                &CRATES_IO.replace("follows = \"1.1.7\"", "follows = \"1.1.6\"")
            )
            .is_ok()
        );
    }

    /// Verifies: REQ-CI-634. Technique: partition. Oracle:
    /// specification (an upstream is named once a crate).
    #[test]
    fn an_upstream_named_twice_is_the_reader_s_error() {
        let twice = format!(
            "{}\n[[package.metadata.atomos.origin.upstream]]\n{CRATES_IO}",
            upstream(CRATES_IO).replacen("KIND", "adopted", 1)
        );
        assert_eq!(
            read(&manifest(&twice)),
            Err(Error::Twice("rustix".to_owned()))
        );
    }

    /// The workspace's own declarations, one or more of each kind, each by
    /// its crate: an adopted crates.io upstream (rustix), an adopted Git
    /// upstream judged by a crates.io release (`minijinja`), a port of one
    /// upstream and one of two, a studied and a generated crate, and an own
    /// crate, this one.
    const RECORDS: [(&str, &str); 7] = [
        (
            "atomos-syscall",
            include_str!("../../atomos-syscall/Cargo.toml"),
        ),
        (
            "atomos-jinja",
            include_str!("../../atomos-jinja/Cargo.toml"),
        ),
        (
            "atomos-calculator",
            include_str!("../../atomos-calculator/Cargo.toml"),
        ),
        (
            "atomos-shell",
            include_str!("../../atomos-shell/Cargo.toml"),
        ),
        ("atomos-yaml", include_str!("../../atomos-yaml/Cargo.toml")),
        (
            "atomos-wayland-protocols",
            include_str!("../../atomos-wayland-protocols/Cargo.toml"),
        ),
        ("atomos-cargo-workspace", include_str!("../Cargo.toml")),
    ];

    /// Each upstream `origin` holds, field by field as its table names
    /// them.
    fn fields_read(origin: &Origin) -> Vec<BTreeMap<String, String>> {
        origin
            .upstreams()
            .iter()
            .map(|upstream| {
                [
                    ("name", Some(upstream.name().to_owned())),
                    ("source", Some(upstream.source().to_string())),
                    ("version", Some(upstream.version().to_owned())),
                    ("follows", upstream.follows().map(str::to_owned)),
                    ("licence", Some(upstream.licence().to_owned())),
                    ("published", upstream.published().map(str::to_owned)),
                    ("checksum", upstream.checksum().map(str::to_owned)),
                ]
                .into_iter()
                .filter_map(|(key, value)| Some((key.to_owned(), value?)))
                .collect()
            })
            .collect()
    }

    /// The declaration of `manifest` as TOML's generic table holds it: its
    /// kind, and each upstream's every key with its string.
    fn fields_written(manifest: &str) -> (String, Vec<BTreeMap<String, String>>) {
        let table: toml::Table = manifest.parse().expect("a manifest");
        let origin = super::TABLE
            .split('.')
            .try_fold(&table, |table, key| table.get(key)?.as_table())
            .expect("the origin's table");
        let kind = origin
            .get("kind")
            .and_then(toml::Value::as_str)
            .expect("a kind")
            .to_owned();
        let upstreams = origin.get("upstream").map_or_else(Vec::new, |upstreams| {
            upstreams
                .as_array()
                .expect("an array of tables")
                .iter()
                .map(|upstream| {
                    upstream
                        .as_table()
                        .expect("a table")
                        .iter()
                        .map(|(key, value)| {
                            (key.clone(), value.as_str().expect("a string").to_owned())
                        })
                        .collect()
                })
                .collect()
        });
        (kind, upstreams)
    }

    /// Verifies: REQ-CI-634 (every crate's origin read by one typed
    /// reader). Technique: scenario, the workspace's own manifests, one or
    /// more of each kind develop holds. Oracle: a second reading -- the
    /// `toml` crate's generic table of the same text, every key of the
    /// declaration with its string: the typed origin holds each key's value
    /// and nothing beside, so that no field is read past or made up.
    #[test]
    fn a_record_of_each_kind_the_workspace_holds_is_read_whole() {
        let mut kinds = BTreeSet::new();
        for (name, manifest) in RECORDS {
            let (kind, upstreams) = fields_written(manifest);
            let origin = read(manifest).map_err(|error| atomos_error::said(&error));
            assert_eq!(
                origin
                    .as_ref()
                    .map(|origin| (origin.kind().to_string(), fields_read(origin))),
                Ok((kind, upstreams)),
                "{name}"
            );
            kinds.extend(origin.map(|origin| origin.kind()));
        }
        assert_eq!(kinds, BTreeSet::from(Kind::ALL));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-634. Technique: property, every TOML
        /// string as a kind. Oracle: invariant (the reader takes exactly
        /// the five names, and nothing else).
        #[test]
        fn a_kind_is_read_only_by_its_one_name(name in "\\PC{0,12}") {
            let text = format!("[package.metadata.atomos.origin]\nkind = {}\n", toml::Value::from(name.clone()));
            let read = read(&manifest(&text));
            match Kind::ALL.into_iter().find(|kind| kind.word() == name) {
                Some(Kind::Own) => prop_assert!(read.is_ok()),
                Some(_) => prop_assert!(
                    matches!(read, Err(Error::Missing { .. })),
                    "{:?}",
                    read
                ),
                None => prop_assert_eq!(read, Err(Error::Kind(name))),
            }
        }
    }
}
