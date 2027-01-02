// SPDX-License-Identifier: Apache-2.0

//! Chain verification for a profile's handshake and names (decision 0346).
//!
//! [`verify`] holds a leaf and the intermediates above it to anchors a
//! caller names, and to nothing else, as `atomos-cryptography`'s verifier
//! does -- OpenSSL's: signatures, times, `basicConstraints`, path lengths,
//! name constraints and the security level -- and asks it, beside, for the
//! handshake the profile's [`Usage`] is, every certificate's extended key
//! usage on the way held to it, and for the host name the leaf is to
//! carry. Then it holds the leaf to the project domain by atomos's own
//! matcher ([`ProjectDomain::permits`]), so that a chain to an anchor
//! without the domain's constraint -- a root of before, or another
//! project's -- vouches for no name outside it either: a host's leaf names
//! host names alone, at least one, each in the domain (never a common name
//! taken for one, an address or a URI beside them); and a workload's leaf
//! names its one SPIFFE ID, of the project's trust domain.
//!
//! The one chain verifier asks revocation as a handshake does (decision
//! 0415 item 5): the chain OpenSSL found valid is judged as the [`Checked`]
//! a caller hands says -- by the program's source, the anchors taken for
//! the project's authority ([`Authority::Project`]), so that a chain to the
//! project's root is judged by the register's standing, or by nothing for a
//! reason of the closed list --, with no default. A server that verifies a client's
//! certificate by it hands the `Checked` its own constructor took, so that
//! one source judges the chain (D-20261226-2153).

use atomos_cryptography::certificate::{self, Certificate, Verification};
use atomos_cryptography::tls::revocation::{Authority, Checked, Judgement};

use crate::domain::ProjectDomain;
use crate::profile::Usage;
use crate::spiffe::{SpiffeId, Unidentified};

/// Who the leaf is to be.
#[derive(Debug, Clone, Copy)]
pub enum Subject<'a> {
    /// A host by this name, which the leaf carries as a DNS name.
    Host(&'a str),
    /// The workload of this SPIFFE ID, the one name its leaf carries.
    Workload(&'a SpiffeId),
    /// Any name the project domain permits: a receiver that takes every
    /// machine of the project's.
    Any,
}

/// What a chain is verified for.
#[derive(Debug, Clone, Copy)]
pub struct Expected<'a> {
    /// The project domain every name of the leaf is under.
    pub domain: &'a ProjectDomain,
    /// The handshake it is for.
    pub usage: Usage,
    /// Who the leaf is to be.
    pub subject: Subject<'a>,
    /// When, in seconds since 1970; now where it is `None`.
    pub at: Option<i64>,
}

/// Why a chain is not the one expected.
#[derive(Debug, thiserror::Error)]
pub enum Unverified {
    /// OpenSSL did not verify it -- its signatures, times, constraints,
    /// handshake or name --, or its revocation source says it is revoked.
    #[error(transparent)]
    Chain(#[from] certificate::Unverified),
    /// The leaf names a host outside the project domain.
    #[error("the leaf names {name}, outside the project domain {domain} (Q-365)")]
    Outside {
        /// The name.
        name: String,
        /// The project domain.
        domain: String,
    },
    /// A host's leaf names no host, or something besides host names.
    #[error(
        "the leaf names {names} subject(s), {hosts} of them host names, where a host's leaf \
         names host names alone, at least one"
    )]
    NotHosts {
        /// Its alternative names.
        names: usize,
        /// Its alternative DNS names.
        hosts: usize,
    },
    /// A workload's SPIFFE ID is of another trust domain than the
    /// project's, or names no workload.
    #[error("the workload's SPIFFE ID")]
    Identity(#[from] Unidentified),
    /// A workload's leaf names more than its one SPIFFE ID, or another.
    #[error("the leaf names {named:?}, where a workload's names its SPIFFE ID {id} alone")]
    Workload {
        /// What the leaf names, its URIs.
        named: Vec<String>,
        /// The ID expected.
        id: String,
    },
}

/// Whether `leaf`, with `intermediates` above it, chains to one of
/// `anchors` and to nothing else, for what `expected` says, its chain
/// judged for revocation as `checked` says ([`certificate::verify`]): the
/// judgement of a chain taken, none where nothing was asked.
///
/// # Errors
///
/// [`Unverified`] saying what is not as expected; [`Unverified::Chain`]
/// with [`certificate::Unverified::Revoked`] where the source says the
/// chain is revoked.
pub fn verify(
    leaf: &Certificate,
    intermediates: &[Certificate],
    anchors: &[Certificate],
    expected: &Expected<'_>,
    checked: &Checked,
) -> Result<Option<Judgement>, Unverified> {
    let host = match expected.subject {
        Subject::Host(host) => Some(host),
        Subject::Workload(_) | Subject::Any => None,
    };
    let judgement = certificate::verify(
        leaf,
        intermediates,
        anchors,
        &Verification {
            at: expected.at,
            usage: Some(expected.usage.extended()),
            host,
        },
        Authority::Project,
        checked,
    )?;
    let hosts = leaf.dns_names().map_err(certificate::Unverified::from)?;
    if !matches!(expected.subject, Subject::Workload(_))
        && (hosts.is_empty() || hosts.len() != leaf.alternative_names())
    {
        return Err(Unverified::NotHosts {
            names: leaf.alternative_names(),
            hosts: hosts.len(),
        });
    }
    if let Some(name) = hosts
        .into_iter()
        .find(|name| !expected.domain.permits(name))
    {
        return Err(Unverified::Outside {
            name,
            domain: expected.domain.as_str().to_owned(),
        });
    }
    if let Subject::Workload(id) = expected.subject {
        id.clone().of_workload(expected.domain)?;
        let named = leaf.uris().map_err(certificate::Unverified::from)?;
        if leaf.alternative_names() != 1 || named.first().map(String::as_str) != Some(id.as_str()) {
            return Err(Unverified::Workload {
                named,
                id: id.as_str().to_owned(),
            });
        }
    }
    Ok(judgement)
}
