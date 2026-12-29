// SPDX-License-Identifier: Apache-2.0

//! The evidence model (decision 0281, R1): what atomos holds of a document
//! about software it reads -- where the document comes from, which bytes it
//! is about and who wrote it, each kept apart from the others.
//!
//! What a document says is one of the model's assertions: a composition
//! (an artefact holds a component: [`crate::cyclonedx::Component`]), a
//! vulnerability record (versions of a component are affected:
//! [`crate::cyclonedx::Vulnerability`], [`crate::osv::Record`]) or a
//! statement (a vulnerability does or does not affect a product:
//! [`crate::statement::Statement`]). A CycloneDX document carries the
//! [`Origin`] it was read from ([`crate::cyclonedx::Document::origin`]); an
//! OSV record is a feed's, and what is known of where it comes from -- the
//! feed, when it was fetched -- is the feed's reader's (`atomos-scan`), not
//! the record's.
//!
//! Three things are never taken from the document itself:
//! - **who wrote it** ([`Writer`]): its reader is told, by the caller that
//!   knows; a document that calls itself atomos's is not atomos's for it;
//! - **who vouches for it** ([`Authorship`]): "author unverified" until a
//!   signature checks against a root atomos carries (roadmap M4.111), never
//!   the author it declares, which is kept as declared;
//! - **which vulnerability it is about**: the feeds' identity (decision
//!   0075); a document's own aliases are recorded and join nothing.
//!
//! Which bytes a document is about ([`Integrity`]) is judged against a
//! subject, by the digest the document names: the same is bound, none is
//! unbound, another is refused -- it describes other bytes, typically the
//! release before.

use std::fmt;
use std::time::SystemTime;

/// The SHA-256 of a document, or of the artefact a document names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Digest([u8; atomos_cryptography::digest::SHA256]);

impl Digest {
    /// The SHA-256 of `bytes`.
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        Self(atomos_cryptography::digest::content(bytes))
    }

    /// The SHA-256 of everything `reader` holds, read through it a piece at
    /// a time: a file of any size, never in memory at once.
    ///
    /// # Errors
    ///
    /// The reader's error.
    pub fn read(mut reader: impl std::io::Read) -> Result<Self, std::io::Error> {
        let mut hashing = atomos_cryptography::digest::Hashing::content();
        hashing.update_from(&mut reader)?;
        Ok(Self(hashing.finish()))
    }
}

/// A digest as a document writes one: 64 hexadecimal digits, lowercase or
/// uppercase -- what a document names its subject by, its integrity judged
/// by it (decision 0281, R1).
impl std::str::FromStr for Digest {
    type Err = Unwritten;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let mut bytes = [0; atomos_cryptography::digest::SHA256];
        if text.len() != 2 * bytes.len() {
            return Err(Unwritten(text.to_owned()));
        }
        hex::decode_to_slice(text, &mut bytes).map_err(|_| Unwritten(text.to_owned()))?;
        Ok(Self(bytes))
    }
}

/// Why a text is no SHA-256.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("`{0}` is no SHA-256: 64 hexadecimal digits")]
pub struct Unwritten(pub String);

/// Lowercase hexadecimal, as atomos writes every digest (decision 0053).
impl fmt::Display for Digest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&hex::encode(self.0))
    }
}

/// Who wrote a document, as its reader is told by whoever hands it over,
/// never as the document says of itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Writer {
    /// atomos: the bill of an image `atomos build` wrote, handed to
    /// `atomos scan` as such by whoever built the image. What atomos writes
    /// in its own namespace of properties (`atomos:`) is read from it.
    Atomos,
    /// Anyone else -- a supplier, a scanner, a tool -- whatever the
    /// document says it is: atomos's own namespace of properties is
    /// stripped from it, and every reference in it held to the document
    /// ([`Reference::Namespaced`]).
    ThirdParty,
}

impl Writer {
    /// The word the writer is said with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Atomos => "atomos",
            Self::ThirdParty => "third party",
        }
    }
}

/// Who vouches for a document's words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Authorship {
    /// No signature over it checked against a root atomos carries: its
    /// declared author is no more than declared. Signatures are read with
    /// roadmap M4.111.
    Unverified,
}

/// How a person is told it: "author unverified".
impl fmt::Display for Authorship {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unverified => formatter.write_str("author unverified"),
        }
    }
}

/// Which bytes a document is about, against the subject it is held to:
/// judged when a subject's documents are read (roadmap M4.105).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Integrity {
    /// It names the subject's digest: it is about these bytes. That proves
    /// which bytes, not who wrote it ([`Authorship`]).
    Bound,
    /// It names no digest: what it says may be of any release of the
    /// subject.
    Unbound,
    /// It names another digest and not the subject's: it is about other
    /// bytes -- the release before, typically -- and refused.
    Refused {
        /// The digest it names.
        named: Digest,
        /// The subject's, where it holds bytes: none for a tree of no file
        /// or a link, whose bytes no digest names.
        subject: Option<Digest>,
    },
}

/// The format a document is written in, and its version.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Format {
    /// CycloneDX's JSON, of the specification's version it names: `1.4` to
    /// `1.7`.
    CycloneDx {
        /// Its `specVersion`.
        version: String,
    },
    /// OpenVEX's JSON, of the specification's version its `@context`
    /// names: `0.2.0`.
    OpenVex {
        /// The version read.
        version: String,
    },
    /// SARIF's JSON, of the version its `version` names: `2.1.0`.
    Sarif {
        /// Its `version`.
        version: String,
    },
}

/// How a person is told it, as its specification names itself and the
/// version read: `CycloneDX 1.6`, `OpenVEX 0.2.0`, `SARIF 2.1.0`.
impl fmt::Display for Format {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CycloneDx { version } => write!(formatter, "CycloneDX {version}"),
            Self::OpenVex { version } => write!(formatter, "OpenVEX {version}"),
            Self::Sarif { version } => write!(formatter, "SARIF {version}"),
        }
    }
}

/// Where a document comes from: the facts its assertions carry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    /// The format it is written in.
    pub format: Format,
    /// The SHA-256 of its bytes, as read.
    pub sha256: Digest,
    /// Who wrote it, as its reader was told.
    pub writer: Writer,
    /// Who vouches for it.
    pub authorship: Authorship,
    /// The authors it declares, by name, as declared: never taken as who
    /// wrote it.
    pub authors: Vec<String>,
    /// The supplier it declares, by name, as declared.
    pub supplier: Option<String>,
    /// The moment it says it was made, where it says one: what it is
    /// current by (decision 0147).
    pub moment: Option<SystemTime>,
}

/// A reference within a document (CycloneDX's `bom-ref`), as atomos holds
/// it: one of a document atomos wrote is its own, one of any other held to
/// that document by its digest, so that no reference of a third party's can
/// ever be one of atomos's -- the image's `image` among them.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reference {
    /// A reference of a document atomos wrote, as written.
    Own(String),
    /// A reference of a third party's document, within it.
    Namespaced {
        /// The document's SHA-256.
        document: Digest,
        /// The reference as written there.
        local: String,
    },
}

impl Reference {
    /// The reference `local`, as a document of `writer` whose SHA-256 is
    /// `document` writes it.
    #[must_use]
    pub fn of(local: &str, writer: Writer, document: Digest) -> Self {
        match writer {
            Writer::Atomos => Self::Own(local.to_owned()),
            Writer::ThirdParty => Self::Namespaced {
                document,
                local: local.to_owned(),
            },
        }
    }
}

/// An own reference as written; one held to its document as
/// `sha256:<digest>#<reference>`, which no reference atomos writes is.
impl fmt::Display for Reference {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Own(local) => formatter.write_str(local),
            Self::Namespaced { document, local } => write!(formatter, "sha256:{document}#{local}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Authorship, Digest, Format, Reference, Unwritten, Writer};

    /// A reader whose every read fails.
    struct Failing;

    impl std::io::Read for Failing {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("gone"))
        }
    }

    /// The SHA-256 of nothing, as `sha256sum` writes it.
    const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    #[test]
    fn a_digest_is_written_as_lowercase_hexadecimal() {
        // Requirement: a document's digest is the SHA-256 of its bytes,
        // written as atomos writes every digest (decision 0281, R1; decision
        // 0053). Technique: an example. Oracle: SHA-256 of nothing, as
        // `sha256sum` writes it.
        assert_eq!(Digest::of(b"").to_string(), EMPTY);
    }

    #[test]
    fn a_digest_read_through_a_reader_is_the_digest_of_its_bytes() {
        // Requirement: a copied file is hashed as a stream, never read into
        // memory whole (roadmap M4.105, review 1 nit). Technique: relation
        // -- the stream's digest against the whole bytes', of nothing and of
        // more than one buffer's worth; a reader that fails. Oracle:
        // SHA-256 of nothing, as `sha256sum` writes it.
        assert_eq!(
            Digest::read(std::io::empty())
                .map(|digest| digest.to_string())
                .ok(),
            Some(EMPTY.to_owned())
        );
        let large = vec![7_u8; 3 * 8192 + 5];
        assert_eq!(
            Digest::read(large.as_slice()).ok(),
            Some(Digest::of(&large))
        );
        assert!(Digest::read(Failing).is_err());
    }

    #[test]
    fn a_digest_a_document_writes_reads_in_either_case_and_nothing_else() {
        // Requirement: the digest a document names its subject by is read
        // as SHA-256 writes it, so that integrity is judged by it (decision
        // 0281, R1; M4.105). Technique: partitions -- lowercase, uppercase,
        // one digit short and one long, a digit no hexadecimal one, a
        // character of more than one byte. Oracle: SHA-256 of nothing, as
        // `sha256sum` writes it.
        assert_eq!(EMPTY.parse::<Digest>(), Ok(Digest::of(b"")));
        assert_eq!(EMPTY.to_uppercase().parse::<Digest>(), Ok(Digest::of(b"")));
        for written in [
            EMPTY[1..].to_owned(),
            format!("{EMPTY}0"),
            EMPTY.replacen('e', "g", 1),
            format!("{}\u{e9}", &EMPTY[2..]),
            String::new(),
        ] {
            assert_eq!(
                written.parse::<Digest>(),
                Err(Unwritten(written.clone())),
                "{written}"
            );
        }
        assert_eq!(
            Unwritten("x".to_owned()).to_string(),
            "`x` is no SHA-256: 64 hexadecimal digits"
        );
    }

    #[test]
    fn authorship_is_unverified_and_said_so() {
        // Requirement: a document is never attributed to the author it
        // claims; until a signature checks it is "author unverified"
        // (decision 0281, R1). Technique: the one value. Oracle: R1 as
        // written.
        assert_eq!(Authorship::Unverified.to_string(), "author unverified");
        assert_eq!(Writer::Atomos.word(), "atomos");
        assert_eq!(Writer::ThirdParty.word(), "third party");
    }

    #[test]
    fn a_format_is_said_by_its_specification_s_name_and_version() {
        // Requirement: a document's format is told a person as its
        // specification names itself, with the version read (decision 0281,
        // R1; roadmap M9.61's software inventory names a bill's). Technique:
        // one example of each format. Oracle: the specifications' names,
        // CycloneDX's and OpenVEX's.
        let cyclonedx = Format::CycloneDx {
            version: "1.6".to_owned(),
        };
        let openvex = Format::OpenVex {
            version: "0.2.0".to_owned(),
        };
        assert_eq!(cyclonedx.to_string(), "CycloneDX 1.6");
        assert_eq!(openvex.to_string(), "OpenVEX 0.2.0");
    }

    #[test]
    fn a_third_party_s_reference_is_never_one_of_atomos_s() {
        // Requirement: every bom-ref of a document atomos did not write is
        // held to the document's digest (decision 0281, R2). Technique:
        // hostile partition -- a third party's reference spelled as
        // atomos's own `image`. Oracle: R2.
        let document = Digest::of(b"a supplier's bill");
        let own = Reference::of("image", Writer::Atomos, document);
        let theirs = Reference::of("image", Writer::ThirdParty, document);
        assert_eq!(own, Reference::Own("image".to_owned()));
        assert_eq!(
            theirs,
            Reference::Namespaced {
                document,
                local: "image".to_owned()
            }
        );
        assert_eq!(own.to_string(), "image");
        assert_eq!(theirs.to_string(), format!("sha256:{document}#image"));
    }
}
