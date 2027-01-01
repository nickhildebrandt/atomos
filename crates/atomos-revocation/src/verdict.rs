// SPDX-License-Identifier: Apache-2.0

//! The one call: a verified chain asked of the list and of the register's
//! standing, answered by the verdict atomos-cryptography's check takes
//! ([`Verdict`]): one type for both sides of the check, never a second.

use atomos_clubcard::{Digest, Key, Place, Status};
use atomos_cryptography::tls::revocation::{Certificate, Description, Reason, Source, Verdict};

use crate::list::List;
use crate::standing::Standing;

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

impl<'a> Chain<'a> {
    /// The chain atomos-cryptography's check described, `described`, whose
    /// root is told `anchor`.
    #[must_use]
    pub fn described(anchor: Anchor, described: &'a Description) -> Self {
        Self {
            anchor,
            leaf: Leaf::new(
                *described.issuer(),
                *described.crlite_key(),
                described.serial(),
                described.timestamps(),
            ),
            certificates: described.certificates(),
        }
    }
}

/// The one call (decision 0415 item 5): `chain` asked of the part its
/// anchor names -- a chain to the project's root of the register's
/// standing, no certificate's key locked and every issuer a row, the leaf
/// a row or standing by its issuer, or the chain revoked; a chain of
/// the public web of OneCRL for every certificate and of CRLite for the
/// leaf, any revocation revoking it; an organisation's chain not known
/// until its revocation lists are configured.
#[must_use]
pub fn judge<P: Place>(
    list: Option<&List<P>>,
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
fn public<P: Place>(list: &List<P>, chain: &Chain<'_>) -> Verdict {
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
        Ok(Some(Status::Revoked)) => {
            return Verdict::Revoked {
                source: Source::Crlite,
                as_of,
            };
        }
        Ok(Some(Status::Good)) => {
            return Verdict::NotRevoked {
                source: Source::Crlite,
                as_of,
            };
        }
        Ok(Some(Status::NotEnrolled)) => Reason::NotEnrolled,
        Ok(Some(Status::NotCovered)) => Reason::NotCovered,
        Ok(None) => Reason::NoList,
        Err(_) => Reason::Unreadable,
    };
    Verdict::Unknown { reason }
}
