// SPDX-License-Identifier: Apache-2.0

//! A recipe's source, and a finished release's ([`crate::finished`]): the
//! release's file, pinned ([`Pin`]) by its SHA-256 and size -- or, for a
//! branch's commit, by its content -- and how its project authenticates it.
//! The one place a fetched release is held to both is the engine's
//! `atomos_engine::release::verify`, on the engine's own OpenPGP reader
//! (decision 0024).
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
//!   the recipe's `tree`, which `git archive <tag> | tar -x` and the same
//!   `git write-tree` give in the project's repository -- the commit's own
//!   tree where nothing is marked `export-ignore` and no submodule is left
//!   out. The bump of a pin (M24.12) proves it again for
//!   every new one; the build proves the signature and the pin.
//! - **`commit`**: the project's maintained release branch at a pinned
//!   commit, which counts as its release (D-20261224-0130: glibc's
//!   `release/2.44/master`, as the distributions take it). No commit of a
//!   branch is signed. The file is a forge's archive of the commit, made
//!   on demand -- the project's own host's where it offers one, a mirror's
//!   otherwise; never an archive of atomos's own (the coordinator,
//!   2026-12-24) -- and an archive made on demand has no stable bytes, so
//!   it is not the archive that is pinned but what it holds
//!   ([`Pin::Content`]): the git tree its files make, and atomos's SHA-256
//!   over them in a canonical form, both checked before anything of the
//!   release is read further. That the branch holds the commit was verified
//!   once, in the project's own repository, when the source was pinned. The
//!   recipe says why the project's word is not had, as an unsigned one does;
//!   its `released` moment is the commit's own time.
//! - **`unsigned`**: the project publishes no signature; the pin is
//!   atomos's own checksum, and the recipe says why, so that nobody takes
//!   it for the project's word, and cites where the project announces the
//!   release (`announced`): the recipe's `released` moment, which no
//!   signature vouches for, is cited there and not verified.
//!
//! A key is pinned by the SHA-256 of its primary key packet as a version-4
//! fingerprint frames it -- what atomos trusts, never the fingerprint,
//! SHA-1, which names a key without vouching for it (the cryptography
//! standard of 2026-12-13). It may sign at its pin alone, whatever its own
//! self-signatures are made over (Q-283), and its own revocation still ends
//! it.

use serde::Deserialize;

use crate::value::{GitObject, Https, HttpsFile, Sha256, Word};

/// The release's file: where it is, what it is, and how its project says
/// so.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, try_from = "RawSource")]
pub struct Source {
    /// Where the release is: an address that names its file.
    pub url: HttpsFile,
    /// What atomos pins it by.
    pub pin: Pin,
    /// How its project authenticates it.
    pub authentication: Authentication,
}

/// What a fetched release is held to before anything of it is read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pin {
    /// The file's own bytes: every kind's but a branch's commit.
    File {
        /// Their SHA-256.
        sha256: Sha256,
        /// Their number.
        size: u64,
    },
    /// What the file holds, unpacked: a branch's commit, whose archive its
    /// host makes anew each time ([`Content`]).
    Content(Content),
}

/// A release's content, as an archive of it holds it below its one top
/// directory: its regular files, each executable or not, and its symbolic
/// links -- what a git tree holds.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Content {
    /// The git tree they make (git's `write-tree` over them): the commit's
    /// own tree, which ties the content to the commit the project names.
    /// A name, never a protection: SHA-1 names, it does not vouch.
    pub tree: GitObject,
    /// atomos's SHA-256 over them in canonical form -- each, ordered by its
    /// path's bytes, as three framed fields (its kind, `file`, `executable`
    /// or `link`; its path; the SHA-256 of its bytes or of the link's
    /// target) after the domain `atomos release content`: what atomos
    /// trusts the content by.
    pub sha256: Sha256,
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
    /// A commit of the project's maintained release branch, a forge's
    /// archive of it pinned by its content.
    Commit(Commit),
    /// No signature by the project: atomos's own checksum.
    Unsigned {
        /// Why the project's word is not had.
        reason: String,
        /// Where the project announces the release and its day: the
        /// citation of the recipe's `released`, which nothing verifies.
        announced: Https,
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
    /// The tree of the tag's `git archive` export, which the archive
    /// unpacked was proven to be when the source was pinned: the commit's
    /// own tree where nothing is export-ignored or a submodule.
    pub tree: GitObject,
    /// The key that signs the tag.
    pub key: Key,
}

/// A commit of a project's maintained release branch, and why no word of
/// the project vouches for it. Its content is the source's
/// [`Pin::Content`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commit {
    /// The branch, as the project names it.
    pub branch: Word,
    /// The commit.
    pub commit: GitObject,
    /// Why the project's word is not had.
    pub reason: String,
}

/// A commit as written: the commit and, beside it, its content's pin.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCommit {
    branch: Word,
    commit: GitObject,
    tree: GitObject,
    content: Sha256,
    reason: String,
}

/// A source as written: its kind is the key that is there (S3).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSource {
    url: Https,
    #[serde(default)]
    sha256: Option<Sha256>,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    signature: Option<RawSignature>,
    #[serde(default)]
    checksums: Option<RawChecksums>,
    #[serde(default)]
    tag: Option<Tag>,
    #[serde(default)]
    commit: Option<RawCommit>,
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
    announced: Https,
}

/// Why a source as written is not one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unsound {
    /// An unsigned source that does not say why.
    #[error(
        "an unsigned source, or one of a branch's commit, says why its project's word is not had"
    )]
    Unexplained,
    /// An address that names no file, said as [`Https::stripped`] says it.
    #[error("{} names no file", Https::stripped(&.0.to_string()))]
    Fileless(Https),
    /// None, or more than one, of the four kinds.
    #[error(
        "a source is authenticated in one way: signature, checksums, tag, commit or unsigned -- \
         exactly one of them"
    )]
    NotOneWay,
    /// A branch's commit pinned by its archive's bytes, or another kind's
    /// file not pinned by them.
    #[error(
        "{}",
        if *commit {
            "a branch's commit is pinned by its content, tree and content, not by the bytes of \
             an archive its host makes anew each time: no sha256 or size"
        } else {
            "a release's file is pinned by its sha256 and its size"
        }
    )]
    Pinned {
        /// Whether the source is a branch's commit.
        commit: bool,
    },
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
        let mut content = None;
        if let Some(commit) = raw.commit {
            if commit.reason.trim().is_empty() {
                return Err(Unsound::Unexplained);
            }
            content = Some(Content {
                tree: commit.tree,
                sha256: commit.content,
            });
            kinds.push(Authentication::Commit(Commit {
                branch: commit.branch,
                commit: commit.commit,
                reason: commit.reason,
            }));
        }
        if let Some(RawUnsigned { reason, announced }) = raw.unsigned {
            if reason.trim().is_empty() {
                return Err(Unsound::Unexplained);
            }
            kinds.push(Authentication::Unsigned { reason, announced });
        }
        let url = HttpsFile::try_from(raw.url).map_err(Unsound::Fileless)?;
        let authentication = kinds
            .pop()
            .filter(|_| kinds.is_empty())
            .ok_or(Unsound::NotOneWay)?;
        let pin = match (content, raw.sha256, raw.size) {
            (Some(content), None, None) => Pin::Content(content),
            (None, Some(sha256), Some(size)) => Pin::File { sha256, size },
            (content, _, _) => {
                return Err(Unsound::Pinned {
                    commit: content.is_some(),
                });
            }
        };
        Ok(Self {
            url,
            pin,
            authentication,
        })
    }
}

impl Pin {
    /// Its fields fed into `framed`, as a recipe's key takes them: the
    /// file's SHA-256 and its size, eight bytes least significant first; or
    /// the content's tree and SHA-256 -- twenty bytes, not thirty-two, first,
    /// so that the two kinds never feed the same fields.
    pub fn keyed(&self, framed: &mut atomos_cryptography::digest::Framed) {
        match self {
            Self::File { sha256, size } => {
                framed.field(sha256.bytes()).field(&size.to_le_bytes());
            }
            Self::Content(content) => {
                framed
                    .field(content.tree.bytes())
                    .field(content.sha256.bytes());
            }
        }
    }
}

impl Authentication {
    /// The key it trusts, if any.
    #[must_use]
    pub fn key(&self) -> Option<&Key> {
        match self {
            Self::Signature { key, .. } | Self::Checksums { key, .. } => Some(key),
            Self::Tag(tag) => Some(&tag.key),
            Self::Commit(_) | Self::Unsigned { .. } => None,
        }
    }

    /// Its kind's word, as the recipe writes it.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Signature { .. } => "signature",
            Self::Checksums { .. } => "checksums",
            Self::Tag(_) => "tag",
            Self::Commit(_) => "commit",
            Self::Unsigned { .. } => "unsigned",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Source;

    /// Requirement: a source is authenticated in exactly one way, and an
    /// unsigned one says why (decision 0282, S3; brief: "a checksum of our own
    /// ... named as such") and cites where its release is announced, its
    /// moment's one source (the review of block baseindex, finding 3); a
    /// branch's commit is pinned by its content and never by an archive's
    /// bytes, every other kind by its file's (the coordinator's ruling on
    /// block gnupart, 2026-12-24). Technique: equivalence partitioning.
    /// Oracle: the shapes' rules.
    /// Requirement: a source hands on the file its address names, as it was
    /// read -- the last part of its path -- so that no reader of it asks
    /// again and has a case of none to answer (roadmap M24.4). Technique:
    /// example-based, a file below directories. Oracle: the address's last
    /// part.
    #[test]
    fn a_source_hands_on_the_file_its_address_names() {
        let source = atomos_yaml::read::<Source>(&format!(
            "url: https://example.org/releases/1.3/zlib-1.3.1.tar.xz\nsha256: {}\nsize: 1\n\
             unsigned:\n  reason: x\n  announced: https://a.org/news\n",
            "0".repeat(64)
        ))
        .expect("a source");
        assert_eq!(source.url.file(), "zlib-1.3.1.tar.xz");
        assert_eq!(
            source.url.to_string(),
            "https://example.org/releases/1.3/zlib-1.3.1.tar.xz"
        );
    }

    #[test]
    fn a_source_is_authenticated_in_exactly_one_way() {
        let head = format!(
            "url: https://example.org/a.tar\nsha256: {}\nsize: 1\n",
            "0".repeat(64)
        );
        let read = |tail: &str| atomos_yaml::read::<Source>(&format!("{head}{tail}"));
        let commit = |reason: &str| {
            format!(
                "commit:\n  branch: release/2.44/master\n  commit: {}\n  tree: {}\n  content: \
                 {}\n  reason: {reason}\n",
                "a".repeat(40),
                "b".repeat(40),
                "c".repeat(64)
            )
        };
        for (tail, says) in [
            ("", "exactly one"),
            (
                "unsigned:\n  reason: x\n  announced: https://a.org/news\nchecksums:\n  url: https://a.org/s\n  key:\n    file: k\n    sha256: 0000000000000000000000000000000000000000000000000000000000000000\n",
                "exactly one",
            ),
            (
                "unsigned:\n  reason: \" \"\n  announced: https://a.org/news\n",
                "says why",
            ),
            ("unsigned:\n  reason: x\n", "missing field `announced`"),
            (
                "unsigned:\n  reason: x\n  announced: http://a.org/news\n",
                "no HTTPS address",
            ),
            (&commit("\" \""), "one of a branch's commit, says why"),
            // A branch's commit pinned by its archive's bytes.
            (&commit("x"), "pinned by its content"),
        ] {
            let refused = read(tail).expect_err(tail);
            assert!(
                atomos_error::said(&refused).contains(says),
                "{tail}: {}",
                atomos_error::said(&refused)
            );
        }
        // A branch's commit: a forge's archive pinned by its content, no key
        // of the project's.
        let commit = atomos_yaml::read::<Source>(&format!(
            "url: https://example.org/a.tar.gz\n{}",
            commit("x")
        ))
        .expect("a branch's commit");
        assert_eq!(commit.authentication.kind(), "commit");
        assert!(commit.authentication.key().is_none());
        let super::Pin::Content(content) = &commit.pin else {
            panic!("a content pin: {:?}", commit.pin);
        };
        assert_eq!(content.tree.to_string(), "b".repeat(40));
        assert_eq!(content.sha256.to_string(), "c".repeat(64));
        // Every other kind's file is pinned by its bytes.
        let unpinned = atomos_yaml::read::<Source>(
            "url: https://example.org/a.tar\nsize: 1\nunsigned:\n  reason: x\n  announced: \
             https://a.org/news\n",
        )
        .expect_err("no sha256");
        assert!(
            atomos_error::said(&unpinned).contains("pinned by its sha256 and its size"),
            "{}",
            atomos_error::said(&unpinned)
        );
        let directory = atomos_yaml::read::<Source>(&format!(
            "url: https://example.org/\nsha256: {}\nsize: 1\nunsigned:\n  reason: x\n  announced: https://a.org/news\n",
            "0".repeat(64)
        ))
        .expect_err("no file");
        assert!(
            atomos_error::said(&directory).contains("names no file"),
            "{}",
            atomos_error::said(&directory)
        );
        // An address said in a refusal keeps neither its query nor its user
        // information, which can hold a token.
        let queried = atomos_yaml::read::<Source>(&format!(
            "url: https://example.org/x?token=hunter2/\nsha256: {}\nsize: 1\nunsigned:\n  reason: x\n  announced: https://a.org/news\n",
            "0".repeat(64)
        ))
        .expect_err("no file");
        let said = atomos_error::said(&queried);
        assert!(
            said.contains("https://example.org/x names no file"),
            "{said}"
        );
        assert!(!said.contains("hunter2"), "{said}");
    }
}
