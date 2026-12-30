// SPDX-License-Identifier: Apache-2.0

//! The one call and its verdict: a verified chain asked of the list and of
//! the register's standing.

use atomos_clubcard::{Digest, Key, Status};

use crate::list::List;
use crate::standing::Standing;

/// A moment, in milliseconds since the Unix epoch: a signed moment of
/// Mozilla's (Remote Settings' `last_modified`), a Certificate Transparency
/// timestamp, the last register state that reached the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Moment(pub u64);

/// Who answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// Mozilla's CRLite filters: a server certificate.
    Crlite,
    /// Mozilla's OneCRL: an intermediate, or a key by its subject.
    OneCrl,
    /// The project's admission register, by its table of standing.
    Register,
}

/// Why a verdict is not known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// The leaf carries no Certificate Transparency timestamp, which
    /// CRLite asks by.
    NoTimestamp,
    /// No timestamp of the leaf lies in what the filters have read of its
    /// logs: a certificate newer than the list, or of a log it does not
    /// read.
    NotCovered,
    /// The leaf's issuer is in no filter: an issuer outside the root
    /// program's revocation data.
    NotEnrolled,
    /// The chain ends at an organisation's root, whose revocation lists
    /// are not configured (decision 0415 item 8).
    PrivateAnchor,
    /// The part the chain is asked of is not on the machine: no list, or
    /// no table of standing.
    NoList,
}

/// What a chain is, by its certificates' revocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// A certificate of the chain is revoked -- by the register, it is not
    /// held admitted and unlocked -- as the source said at its moment.
    Revoked {
        /// Who said so.
        source: Source,
        /// The moment of what said so.
        as_of: Moment,
    },
    /// No certificate of the chain is revoked, as of the source's moment.
    NotRevoked {
        /// Who answered.
        source: Source,
        /// The moment of the answer.
        as_of: Moment,
    },
    /// Not known.
    Unknown {
        /// Why.
        reason: Reason,
    },
}

/// The root a verified chain ends at, which decides the part it is asked
/// of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Anchor {
    /// A root of the public web, Mozilla's root program: the list.
    Public,
    /// The project's own authority: the register's standing.
    Project,
    /// An organisation's root the project trusts.
    Organisation,
}

/// A certificate of a chain, by the hashes it is asked by (each SHA-256,
/// computed by atomos-cryptography's digest).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Certificate {
    /// Of its DER `SubjectPublicKeyInfo`: what the register's standing holds.
    pub subject_key: Digest,
    /// Of its issuer's DER Name followed by its serial's octets: OneCRL's
    /// entry by issuer and serial.
    pub issuer_serial: Digest,
    /// Of its subject's DER Name followed by the SHA-256 of its DER
    /// `SubjectPublicKeyInfo`: OneCRL's entry by subject and key.
    pub subject_and_key: Digest,
}

/// The leaf, as CRLite asks it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Leaf<'a> {
    /// Its key: its issuer's `SubjectPublicKeyInfo` hash, the hash of that and
    /// its serial, and its serial.
    key: Key<'a>,
    /// The Certificate Transparency timestamps it embeds: each log's
    /// identifier and the moment the log gave, in milliseconds.
    timestamps: &'a [(Digest, u64)],
}

impl<'a> Leaf<'a> {
    /// The leaf whose issuer's DER `SubjectPublicKeyInfo` hashes to
    /// `issuer`, whose serial's octets, as its INTEGER holds them, are
    /// `serial`, `hash` the SHA-256 of `issuer` followed by `serial`, and
    /// which embeds `timestamps`: each log's identifier and the moment the
    /// log gave, in milliseconds since the Unix epoch.
    #[must_use]
    pub fn new(
        issuer: Digest,
        hash: Digest,
        serial: &'a [u8],
        timestamps: &'a [(Digest, u64)],
    ) -> Self {
        Self {
            key: Key::new(issuer, hash, serial),
            timestamps,
        }
    }

    /// Its key, as the filters ask it.
    pub(crate) const fn key(&self) -> &Key<'a> {
        &self.key
    }

    /// The timestamps it embeds.
    pub(crate) const fn timestamps(&self) -> &'a [(Digest, u64)] {
        self.timestamps
    }
}

/// A chain OpenSSL has verified, as the one call asks it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chain<'a> {
    /// The root it ends at.
    pub anchor: Anchor,
    /// Its leaf, for CRLite.
    pub leaf: Leaf<'a>,
    /// Each certificate of it, the leaf first, for OneCRL and the register.
    pub certificates: &'a [Certificate],
}

/// The one call (decision 0415 item 5): `chain` asked of the part its
/// anchor names -- a chain to the project's root of the register's
/// standing, every certificate's key held or the chain revoked; a chain of
/// the public web of OneCRL for every certificate and of CRLite for the
/// leaf, any revocation revoking it; an organisation's chain not known
/// until its revocation lists are configured.
#[must_use]
pub fn judge<B: AsRef<[u8]>>(
    list: Option<&List<B>>,
    standing: Option<&Standing>,
    chain: &Chain<'_>,
) -> Verdict {
    match chain.anchor {
        Anchor::Project => standing.map_or(
            Verdict::Unknown {
                reason: Reason::NoList,
            },
            |standing| {
                standing.judge(
                    chain
                        .certificates
                        .iter()
                        .map(|certificate| &certificate.subject_key),
                )
            },
        ),
        Anchor::Organisation => Verdict::Unknown {
            reason: Reason::PrivateAnchor,
        },
        Anchor::Public => list.map_or(
            Verdict::Unknown {
                reason: Reason::NoList,
            },
            |list| public(list, chain),
        ),
    }
}

/// A chain of the public web asked of the list.
fn public<B: AsRef<[u8]>>(list: &List<B>, chain: &Chain<'_>) -> Verdict {
    if chain
        .certificates
        .iter()
        .any(|certificate| list.onecrl(certificate))
    {
        return Verdict::Revoked {
            source: Source::OneCrl,
            as_of: list.onecrl_moment(),
        };
    }
    if chain.leaf.timestamps.is_empty() {
        return Verdict::Unknown {
            reason: Reason::NoTimestamp,
        };
    }
    let as_of = list.crlite_moment();
    let reason = match list.crlite(&chain.leaf) {
        Some(Status::Revoked) => {
            return Verdict::Revoked {
                source: Source::Crlite,
                as_of,
            };
        }
        Some(Status::Good) => {
            return Verdict::NotRevoked {
                source: Source::Crlite,
                as_of,
            };
        }
        Some(Status::NotEnrolled) => Reason::NotEnrolled,
        Some(Status::NotCovered) => Reason::NotCovered,
        None => Reason::NoList,
    };
    Verdict::Unknown { reason }
}
