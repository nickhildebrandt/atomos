// SPDX-License-Identifier: Apache-2.0

//! A recipe's source: the release's file, pinned by its SHA-256 and size,
//! and how its project authenticates it. The one place a fetched release is
//! held to both is the engine's `atomos_engine::release::verify`, on the
//! engine's own OpenPGP reader (decision 0024).
//!
//! The project's own authentication, in one of four kinds, the kind the key
//! (decision 0282, S3):
//!
//! - **`signature`**: an OpenPGP signature beside the release, over the
//!   file as published or over it decompressed -- kernel.org signs the
//!   uncompressed tar (`.tar.sign`), so that one signature covers every
//!   compression it offers.
//! - **`checksums`**: a clear-signed list of checksums that names the file
//!   (OpenZFS's, kernel.org's directories).
//! - **`tag`**: the project signs a git tag, not a file. The tag object, as
//!   `git cat-file tag` prints it, is carried beside the recipe and pinned
//!   by its SHA-256; its signature must hold, and it must name the recipe's
//!   tag and the commit the recipe names. The file is the forge's archive of
//!   that tag, pinned by atomos's SHA-256. That the archive *is* the commit's
//!   tree rests on git's object names, which are SHA-1 -- a name, not a
//!   protection, by the cryptography standard of 2026-12-13 -- so it is
//!   proven once, whenever a source is pinned, and recorded: the archive
//!   unpacked, `git init -q && git add -A -f && git write-tree` in it, gives
//!   the recipe's `tree`, which `git rev-parse <tag>^{tree}` gives in the
//!   project's repository. The bump of a pin (M24.12) proves it again for
//!   every new one; the build proves the signature and the pin.
//! - **`unsigned`**: the project publishes no signature; the pin is
//!   atomos's own checksum, and the recipe says why, so that nobody takes
//!   it for the project's word.
//!
//! Where the file is a forge's archive of the release's tag, made by `git
//! archive`, it carries the tag's commit and that commit's date itself:
//! the commit in its pax global header (`comment=`, what `git
//! get-tar-commit-id` prints) and the date as every entry's time. A source
//! may name both (`commit`, `date`), so that a switch takes them from the
//! release rather than writing them ([`crate::system::Derived`]) -- the
//! date the release's own (Q-277 as amended 2026-12-23: a recipe's epoch is
//! its release's date). The engine's `atomos_engine::release::verify` holds
//! the archive to both whenever it is fetched -- for k3s v1.37.4+k3s1 its
//! comment is 7543011913203918f19d4049d8cc58ab42d67605 and every one of its
//! members is of 2026-12-10T20:42:59Z (measured 2026-12-25) -- so a bump of
//! the pin (M24.12) that leaves either behind is refused. A signed tag
//! names its commit itself, so a source of that kind names none beside it.
//!
//! A key is pinned by the SHA-256 of its primary key packet as a version-4
//! fingerprint frames it -- what atomos trusts, never the fingerprint,
//! SHA-1, which names a key without vouching for it (the cryptography
//! standard of 2026-12-13). It may sign at its pin alone, whatever its own
//! self-signatures are made over (Q-283), and its own revocation still ends
//! it.

use serde::Deserialize;

use crate::value::{GitObject, Https, Sha256, Timestamp, Word};

/// The release's file: where it is, what it is, and how its project says
/// so.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, try_from = "RawSource")]
pub struct Source {
    /// Where the release is.
    pub url: Https,
    /// Its SHA-256, which atomos pins.
    pub sha256: Sha256,
    /// Its size in bytes.
    pub size: u64,
    /// How its project authenticates it.
    pub authentication: Authentication,
    /// The commit a forge's archive of the tag carries, where the recipe
    /// names it beside a source of another kind than a signed tag, which
    /// names its own ([`Tag::commit`]); [`Source::commit`] is the
    /// release's, whichever.
    pub commit: Option<GitObject>,
    /// The date of the release's commit, which every entry of a forge's
    /// archive of the tag carries, where the recipe names it.
    pub date: Option<Timestamp>,
}

impl Source {
    /// The release's commit: a signed tag's, or the one a forge's archive
    /// carries, where the recipe names it.
    #[must_use]
    pub fn commit(&self) -> Option<&GitObject> {
        match &self.authentication {
            Authentication::Tag(tag) => Some(&tag.commit),
            _ => self.commit.as_ref(),
        }
    }
}

/// How a project authenticates its release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Authentication {
    /// An OpenPGP signature beside it.
    Signature {
        /// Where the signature is.
        url: Https,
        /// What it is made over.
        over: Signed,
        /// The key that makes it.
        key: Key,
    },
    /// A clear-signed list of checksums that names it.
    Checksums {
        /// Where the list is.
        url: Https,
        /// The key that signs the list.
        key: Key,
    },
    /// A signed git tag, carried beside the recipe.
    Tag(Tag),
    /// No signature by the project: atomos's own checksum.
    Unsigned {
        /// Why the project's word is not had.
        reason: String,
    },
}

/// What a detached signature is made over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Signed {
    /// The file as published.
    File,
    /// The file decompressed (kernel.org's `.tar.sign` over a `.tar.xz`).
    Decompressed,
}

/// A key atomos carries: its file beside the recipes, and its pin.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Key {
    /// Its file in the line's keys, `openssl.pgp`.
    pub file: Word,
    /// The SHA-256 of its primary key packet as a version-4 fingerprint
    /// frames it.
    pub sha256: Sha256,
}

/// A signed git tag: the tag object carried beside the recipe, and the
/// names the tag's identity was proven with when the source was pinned.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tag {
    /// The tag object's file in the line's tags, as `git cat-file tag`
    /// prints it.
    pub file: Word,
    /// That file's SHA-256: what the build trusts it by.
    pub sha256: Sha256,
    /// The tag object's name in the project's repository.
    pub object: GitObject,
    /// The commit it names, which the tag object must name.
    pub commit: GitObject,
    /// The commit's tree, which the archive unpacked was proven to be
    /// when the source was pinned.
    pub tree: GitObject,
    /// The key that signs the tag.
    pub key: Key,
}

/// A source as written: its kind is the key that is there (S3).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSource {
    url: Https,
    sha256: Sha256,
    size: u64,
    #[serde(default)]
    commit: Option<GitObject>,
    #[serde(default)]
    date: Option<Timestamp>,
    #[serde(default)]
    signature: Option<RawSignature>,
    #[serde(default)]
    checksums: Option<RawChecksums>,
    #[serde(default)]
    tag: Option<Tag>,
    #[serde(default)]
    unsigned: Option<RawUnsigned>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSignature {
    url: Https,
    over: Signed,
    key: Key,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawChecksums {
    url: Https,
    key: Key,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUnsigned {
    reason: String,
}

/// Why a source as written is not one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unsound {
    /// An unsigned source that does not say why.
    #[error("an unsigned source says why its project's word is not had")]
    Unexplained,
    /// An address that names no file.
    #[error("{0} names no file")]
    Fileless(String),
    /// None, or more than one, of the four kinds.
    #[error(
        "a source is authenticated in one way: signature, checksums, tag or unsigned -- exactly \
         one of them"
    )]
    NotOneWay,
    /// A commit beside a signed tag, which names its own.
    #[error("a source of a signed tag names its commit in the tag alone: tag.commit")]
    CommitTwice,
}

impl TryFrom<RawSource> for Source {
    type Error = Unsound;

    fn try_from(raw: RawSource) -> Result<Self, Unsound> {
        let mut kinds = Vec::new();
        if let Some(RawSignature { url, over, key }) = raw.signature {
            kinds.push(Authentication::Signature { url, over, key });
        }
        if let Some(RawChecksums { url, key }) = raw.checksums {
            kinds.push(Authentication::Checksums { url, key });
        }
        if let Some(tag) = raw.tag {
            kinds.push(Authentication::Tag(tag));
        }
        if let Some(RawUnsigned { reason }) = raw.unsigned {
            if reason.trim().is_empty() {
                return Err(Unsound::Unexplained);
            }
            kinds.push(Authentication::Unsigned { reason });
        }
        if raw.url.file().is_none() {
            return Err(Unsound::Fileless(raw.url.to_string()));
        }
        let authentication = kinds
            .pop()
            .filter(|_| kinds.is_empty())
            .ok_or(Unsound::NotOneWay)?;
        if raw.commit.is_some() && matches!(authentication, Authentication::Tag(_)) {
            return Err(Unsound::CommitTwice);
        }
        Ok(Self {
            url: raw.url,
            sha256: raw.sha256,
            size: raw.size,
            authentication,
            commit: raw.commit,
            date: raw.date,
        })
    }
}

impl Authentication {
    /// The key it trusts, if any.
    #[must_use]
    pub fn key(&self) -> Option<&Key> {
        match self {
            Self::Signature { key, .. } | Self::Checksums { key, .. } => Some(key),
            Self::Tag(tag) => Some(&tag.key),
            Self::Unsigned { .. } => None,
        }
    }

    /// Its kind's word, as the recipe writes it.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Signature { .. } => "signature",
            Self::Checksums { .. } => "checksums",
            Self::Tag(_) => "tag",
            Self::Unsigned { .. } => "unsigned",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Source;

    /// Requirement: a source is authenticated in exactly one way, and an
    /// unsigned one says why (decision 0282, S3; brief: "a checksum of our own
    /// ... named as such"). Technique: equivalence partitioning. Oracle: the
    /// shapes' rules.
    #[test]
    fn a_source_is_authenticated_in_exactly_one_way() {
        let head = format!(
            "url: https://example.org/a.tar\nsha256: {}\nsize: 1\n",
            "0".repeat(64)
        );
        let read = |tail: &str| atomos_yaml::read::<Source>(&format!("{head}{tail}"));
        let zeros = "0".repeat(64);
        let tag = format!(
            "tag:\n  file: t\n  sha256: {zeros}\n  object: {}\n  commit: {}\n  tree: {}\n  \
             key:\n    file: k\n    sha256: {zeros}\n",
            "0".repeat(40),
            "1".repeat(40),
            "2".repeat(40)
        );
        // The release's commit: a signed tag's own, or the one an archive
        // carries where the recipe names it; none where neither is said.
        let commit = |tail: &str| read(tail).expect(tail).commit().map(ToString::to_string);
        assert_eq!(commit(&tag), Some("1".repeat(40)));
        let unsigned = "unsigned:\n  reason: x\n";
        assert_eq!(
            commit(&format!("commit: {}\n{unsigned}", "7".repeat(40))),
            Some("7".repeat(40))
        );
        assert_eq!(commit(unsigned), None);
        for (tail, says) in [
            ("", "exactly one"),
            (
                "unsigned:\n  reason: x\nchecksums:\n  url: https://a.org/s\n  key:\n    file: k\n    sha256: 0000000000000000000000000000000000000000000000000000000000000000\n",
                "exactly one",
            ),
            ("unsigned:\n  reason: \" \"\n", "says why"),
            // A signed tag names its commit; a second beside it is refused.
            (
                format!("commit: {}\n{tag}", "7".repeat(40)).as_str(),
                "in the tag alone",
            ),
        ] {
            let refused = read(tail).expect_err(tail);
            assert!(
                atomos_error::said(&refused).contains(says),
                "{tail}: {}",
                atomos_error::said(&refused)
            );
        }
        let directory = atomos_yaml::read::<Source>(&format!(
            "url: https://example.org/\nsha256: {}\nsize: 1\nunsigned:\n  reason: x\n",
            "0".repeat(64)
        ))
        .expect_err("no file");
        assert!(
            atomos_error::said(&directory).contains("names no file"),
            "{}",
            atomos_error::said(&directory)
        );
    }
}
