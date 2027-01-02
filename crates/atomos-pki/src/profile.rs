// SPDX-License-Identifier: Apache-2.0

//! The certificate profiles (decision 0346): what each certificate atomos
//! makes says, chosen by what it is for.
//!
//! atomos makes certificates for twelve purposes, and each is a
//! [`Profile`]: the project's root and its intermediates, a machine's leaf,
//! a workload's X.509-SVID, an administrator's admission to one
//! connection, a receiver's pinned certificate, a Secure Boot signer, a
//! cluster's authority, the test world's authority and server, and the
//! anchor and cross-certificate an organisation's own authority is
//! narrowed to the project domain by ([`crate::organisation`]). [`issue`] turns a profile into a request
//! of `atomos-cryptography`'s one encoder ([`certificate::issue`]), the one
//! caller it has outside its own crate (ci/owners.tsv): no other code says
//! which key usage, extended key usage, names, constraints or lifetime a
//! certificate carries, so that a certificate of a purpose is made one way.
//!
//! Each profile holds what its certificates must, and refuses before
//! anything is signed:
//!
//! - **The project's chain** -- root, intermediate, leaf, workload --
//!   is the project domain's alone (Q-365): the root and every
//!   intermediate permit its subtree and exclude every address; a leaf is
//!   issued for host names the domain permits and never for an address, a
//!   workload for a SPIFFE ID of the domain's trust domain. One
//!   intermediate stands below the root (`pathLenConstraint` 1), none below
//!   an intermediate (0), and each intermediate is for one [`Usage`], so
//!   that a client trusting the servers' intermediate takes no client's
//!   certificate for a server's.
//! - **Lifetimes from the policy** ([`policy::INTERNAL_CERTIFICATES`]): a
//!   root, and a cluster's authority, no longer than a root's days and
//!   never past the day NIST IR 8547 ends its algorithm, an intermediate no longer than its days and never
//!   past its root, a leaf never past its intermediate.
//! - **An admission** lives an hour at the most
//!   ([`admission::LONGEST`]), which is what a receiver takes.
//!
//! [`admission::LONGEST`]: atomos_cryptography::tls::admission::LONGEST

#![expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]

use std::borrow::Cow;
use std::net::IpAddr;

use atomos_cryptography::certificate::{
    self, AlternativeName, Certificate, ExtendedKeyUsage, Issuer, Request, Role, Serial,
};
use atomos_cryptography::key::{Kind, PrivateKey, PublicKey};
use atomos_cryptography::policy;
use atomos_cryptography::policy::Purpose;
use atomos_cryptography::policy::keys::{Algorithm, KeyKind};
use atomos_cryptography::tls::admission::{self, Asked, Credential};

use crate::domain::{HostName, ProjectDomain, Unnamed};
use crate::spiffe::{SpiffeId, Unidentified};

/// A day, in the seconds certificates count in.
pub const DAY: i64 = 24 * 60 * 60;

/// How far back a certificate of the project's chain is valid from: an
/// hour before it was made, so that a client whose clock is a little
/// behind does not refuse it.
pub const BACKDATING: i64 = 60 * 60;

/// What an intermediate and the leaves below it are for: the handshakes
/// they admit. Each intermediate is for one, so that what trusts it for one
/// trusts no certificate of another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Usage {
    /// TLS servers: `serverAuth`.
    Serving,
    /// A router pair's members, each a server and a client to the other
    /// (decision 0128): `serverAuth` and `clientAuth`.
    Peering,
    /// Machines proving who they are to a server that asks: `clientAuth`.
    Client,
}

impl Usage {
    /// The extended key usage it is.
    #[must_use]
    pub const fn extended(self) -> ExtendedKeyUsage {
        match self {
            Self::Serving => ExtendedKeyUsage::Server,
            Self::Peering => ExtendedKeyUsage::ServerAndClient,
            Self::Client => ExtendedKeyUsage::Client,
        }
    }

    /// What its intermediate is named for, after the instance's name.
    #[must_use]
    pub const fn group(self) -> &'static str {
        match self {
            Self::Serving => "servers",
            Self::Peering => "peers",
            Self::Client => "clients",
        }
    }
}

/// What a certificate is for, with what its profile needs to say.
#[derive(Debug, Clone, Copy)]
pub enum Profile<'a> {
    /// The project's root (Q-485): signed by its own key, an authority with
    /// one authority below it, permitting the domain's subtree alone.
    Root {
        /// The project domain.
        domain: &'a ProjectDomain,
        /// Its subject's common name.
        name: &'a str,
    },
    /// An intermediate the root issues for one usage: an authority with
    /// none below it, permitting the domain's subtree alone.
    Intermediate {
        /// The project domain.
        domain: &'a ProjectDomain,
        /// Its subject's common name.
        name: &'a str,
        /// What it and its leaves are for.
        usage: Usage,
    },
    /// A machine's or a service's certificate, for host names under the
    /// domain: its subject empty and its names its alternative names alone,
    /// marked critical (RFC 5280, 4.2.1.6), so that a machine's name of 63
    /// bytes under the domain fits where a common name of 64 would not.
    /// It is signed by its usage's intermediate.
    Leaf {
        /// The project domain.
        domain: &'a ProjectDomain,
        /// What it is for: its intermediate's usage.
        usage: Usage,
        /// The names, none an address.
        names: &'a [&'a str],
    },
    /// A workload's X.509-SVID (the X.509-SVID standard; roadmap M5.93):
    /// its SPIFFE ID the one name it has, for both ends of a connection.
    Workload {
        /// The project domain, whose trust domain the ID is of.
        domain: &'a ProjectDomain,
        /// The workload's SPIFFE ID.
        id: &'a SpiffeId,
    },
    /// An administrator's certificate for one connection to a machine's
    /// receiver (decision 0098): issued by the administrator's own key,
    /// with no certificate of its own ([`Issuer::Named`], the
    /// administrator's name and key), for one principal, an hour at the
    /// most, a client's alone.
    Admission {
        /// The principal, `update:<machine>` or `report:<machine>`: its one
        /// name, a URI.
        principal: &'a str,
    },
    /// The certificate a machine's receiver shows over the key its project
    /// made for it (decision 0098): signed by that key, which a client pins
    /// and takes it by, its dates and its name saying nothing.
    Pinned {
        /// The machine's name.
        name: &'a str,
    },
    /// The certificate of a project's Secure Boot signing key (`db`):
    /// signed by its own key, a leaf, naming the key's owner alone.
    SecureBootSigner {
        /// Its subject's common name.
        name: &'a str,
    },
    /// One of a k3s cluster's authorities (decision 0148): signed by its
    /// own key, an authority with none below it whose key signs in its own
    /// name too -- as k3s makes its own, one root per purpose -- under no
    /// name constraint, living as the project's root does.
    ClusterAuthority {
        /// Its subject's common name.
        name: &'a str,
    },
    /// A user of a k3s cluster's API server (decision 0148): a client's
    /// certificate its clients' authority issues, its common name the
    /// user's name, the one name the API server reads of it, living an
    /// intermediate's span at the most and never past its authority.
    ClusterUser {
        /// The user's name: its subject's common name.
        name: &'a str,
    },
    /// The test world's authority (`atomos-engine`'s world): an authority
    /// of the Web PKI a test image trusts, under no name constraint, its
    /// serial fixed so that it is the same at every run.
    WorldAuthority {
        /// Its subject's common name.
        name: &'a str,
    },
    /// A server of the test world: as the Web PKI issues one, for names and
    /// addresses alike.
    WorldServer {
        /// Its subject's common name.
        name: &'a str,
        /// Its names: an address of either family, or a DNS name.
        names: &'a [&'a str],
    },
    /// The anchor an organisation's own authority is held to the project
    /// domain under (D-20261224-1413-11): signed by its own key, which is
    /// thrown away once it has signed the one [`Profile::CrossCertificate`]
    /// below it, an authority of no bound of its own on the authorities
    /// below, permitting the domain alone in every form of name a
    /// constraint holds ([`ProjectDomain::anchored`]).
    ConstraintAnchor {
        /// The project domain.
        domain: &'a ProjectDomain,
        /// Its subject's common name.
        name: &'a str,
    },
    /// An organisation's authority certified anew by its
    /// [`Profile::ConstraintAnchor`] (RFC 4158, 1.5.1): its subject, key,
    /// key identifier and path length, permitting what the authority is
    /// held to under the domain alone -- the domain in every form of name
    /// a constraint holds, or the narrower part of it the authority's own
    /// constraints permit ([`ProjectDomain::held`]) -- so that whatever it
    /// signed chains to the anchor through it, and is held there by it,
    /// also by a reader that takes it as its trust anchor.
    CrossCertificate {
        /// The organisation's authority.
        of: &'a Certificate,
        /// The DER of the `NameConstraints` it carries:
        /// [`crate::domain::Held::der`].
        constraints: &'a [u8],
    },
}

/// Why no certificate was issued.
#[derive(Debug, thiserror::Error)]
pub enum Unissued {
    /// The profile is signed by another kind of issuer than the one given.
    #[error("{profile} is signed by {wanted}")]
    Issuer {
        /// The profile, as said.
        profile: &'static str,
        /// The issuer it is signed by.
        wanted: &'static str,
    },
    /// A name of a leaf is no host's name.
    #[error("{name:?} is no name {profile} is issued for: {why}")]
    Name {
        /// The profile, as said.
        profile: &'static str,
        /// The name.
        name: String,
        /// What it is not.
        why: Unnamed,
    },
    /// A name of a leaf is outside the project domain.
    #[error(
        "{name} is outside the project domain {domain}, which is all the project's CA vouches \
         for (Q-365)"
    )]
    Outside {
        /// The name.
        name: String,
        /// The project domain.
        domain: String,
    },
    /// A name of a leaf is an address, which every constraint of the
    /// project's chain excludes.
    #[error(
        "{name} is an address, which the project's CA certifies for nobody: a server is asked \
         by its name under the project domain"
    )]
    Address {
        /// The address, as written.
        name: String,
    },
    /// A leaf is signed by an authority of another usage than its own.
    #[error("{profile} for {group} is signed by the intermediate for {group} alone")]
    Usage {
        /// The profile, as said.
        profile: &'static str,
        /// The leaf's usage's group.
        group: &'static str,
    },
    /// A key is asked for of a kind whose purpose is not the project's
    /// certificates.
    #[error("a key of the kind {kind} is no key of the project's chain")]
    Chain {
        /// The kind, as the register names it.
        kind: &'static str,
    },
    /// An admission is asked of a key that is no Ed25519 key, the one kind
    /// a receiver admits an issuer by.
    #[error("the key given is no Ed25519 key, the one kind a receiver admits an issuer by")]
    AdmittingKind,
    /// A leaf names nothing.
    #[error("{profile} names no one")]
    Nameless {
        /// The profile, as said.
        profile: &'static str,
    },
    /// A workload's ID is not of the project's trust domain.
    #[error("a workload's SVID")]
    Identity(#[from] Unidentified),
    /// It would live longer than its profile allows, or end before it
    /// begins.
    #[error("{profile} would be valid from {from} to {until}, seconds since 1970: {why}")]
    Lifetime {
        /// The profile, as said.
        profile: &'static str,
        /// When it would begin.
        from: i64,
        /// When it would end.
        until: i64,
        /// What the profile allows.
        why: String,
    },
    /// An organisation's authority's own name constraints leave nothing of
    /// the project's domain to hold it to.
    #[error(transparent)]
    Unheld(#[from] crate::domain::Unheld),
    /// The cryptography would not read a certificate, make a key or sign.
    #[error(transparent)]
    Cryptography(#[from] atomos_cryptography::Refused),
}

impl Profile<'_> {
    /// What it is, as an error says it.
    #[must_use]
    pub const fn said(&self) -> &'static str {
        match self {
            Self::Root { .. } => "the project's root",
            Self::Intermediate { .. } => "an intermediate",
            Self::Leaf { .. } => "a machine's certificate",
            Self::Workload { .. } => "a workload's SVID",
            Self::Admission { .. } => "an administrator's admission",
            Self::Pinned { .. } => "a receiver's pinned certificate",
            Self::SecureBootSigner { .. } => "a Secure Boot signer's certificate",
            Self::ClusterAuthority { .. } => "a cluster's authority",
            Self::ClusterUser { .. } => "a cluster's user's certificate",
            Self::WorldAuthority { .. } => "the test world's authority",
            Self::WorldServer { .. } => "a server of the test world",
            Self::ConstraintAnchor { .. } => "an organisation's constraint anchor",
            Self::CrossCertificate { .. } => "an organisation's cross-certificate",
        }
    }

    /// The issuer it is signed by, as an error says it, and whether
    /// `issuer` is one.
    const fn signed_by(&self, issuer: &Issuer<'_>) -> (&'static str, bool) {
        match self {
            Self::Root { .. }
            | Self::Pinned { .. }
            | Self::SecureBootSigner { .. }
            | Self::ClusterAuthority { .. }
            | Self::WorldAuthority { .. }
            | Self::ConstraintAnchor { .. } => ("its own key", matches!(issuer, Issuer::Itself(_))),
            Self::Intermediate { .. }
            | Self::Leaf { .. }
            | Self::Workload { .. }
            | Self::ClusterUser { .. }
            | Self::WorldServer { .. }
            | Self::CrossCertificate { .. } => (
                "an authority's certificate and key",
                matches!(issuer, Issuer::Authority(..)),
            ),
            Self::Admission { .. } => (
                "an administrator's key alone",
                matches!(issuer, Issuer::Named(..)),
            ),
        }
    }
}

/// A key for a certificate of the project's chain, of the kind of the
/// register `kind` is, from the machine's randomness: of the policy's kind
/// of key for the project's certificates, which every kind of the chain's
/// purpose is, and a test's probe of that algorithm (`KeyKind::probe`).
///
/// # Errors
///
/// [`Unissued::Chain`] for a kind whose purpose is not the project's
/// certificates and that is no probe of their algorithm;
/// [`Unissued::Cryptography`] where OpenSSL would not make one.
pub fn key(kind: KeyKind) -> Result<PrivateKey, Unissued> {
    let chain = Some(Algorithm::Key(policy::INTERNAL_CERTIFICATES.key));
    let probe = matches!(kind, KeyKind::Probe(_)) && kind.algorithm() == chain;
    if kind.row().purpose != Purpose::InternalCertificates && !probe {
        return Err(Unissued::Chain { kind: kind.word() });
    }
    Ok(PrivateKey::made(kind)?)
}

/// When a root made at `from` ends: its days after `from`, and never past
/// the day the policy's algorithm ends.
#[must_use]
pub fn root_until(from: i64) -> i64 {
    let profile = policy::INTERNAL_CERTIFICATES;
    from.saturating_add(profile.root_days.saturating_mul(DAY))
        .min(profile.root_latest)
}

/// The `NameConstraints` a certificate of `profile` carries, in DER: the
/// project domain's own on a root and an intermediate
/// ([`ProjectDomain::constraints`]); the domain in every form on an
/// organisation's constraint anchor ([`ProjectDomain::anchored`]); what
/// the authority is held to on its cross-certificate, as given; none on
/// any other.
fn constrained<'a>(profile: &Profile<'a>) -> Option<Cow<'a, [u8]>> {
    match *profile {
        Profile::Root { domain, .. } | Profile::Intermediate { domain, .. } => {
            Some(Cow::Owned(domain.constraints()))
        }
        Profile::ConstraintAnchor { domain, .. } => {
            Some(Cow::Owned(domain.anchored().der().to_vec()))
        }
        Profile::CrossCertificate { constraints, .. } => Some(Cow::Borrowed(constraints)),
        _ => None,
    }
}

/// What `request` is, where `profile` is one of an authority held to a
/// domain -- a constraint anchor, a cross-certificate, a root, an
/// intermediate: its subject, its role, its usage and the authority a
/// cross-certificate certifies anew; what it permits is [`constrained`]'s.
/// Nothing of any other, whose arm of [`issue`] says what it is.
fn of_an_authority<'a>(profile: &Profile<'a>, request: &mut Request<'a>) {
    match *profile {
        Profile::ConstraintAnchor { name, .. } => {
            request.subject = Some(name);
            request.role = Role::Authority { path_length: None };
        }
        Profile::CrossCertificate { of, .. } => {
            request.role = Role::Authority {
                path_length: of.path_length(),
            };
            request.cross = Some(of);
        }
        Profile::Root { name, .. } => {
            request.subject = Some(name);
            request.role = Role::Authority {
                path_length: Some(1),
            };
        }
        Profile::Intermediate { name, usage, .. } => {
            request.subject = Some(name);
            request.role = Role::Authority {
                path_length: Some(0),
            };
            request.usage = Some(usage.extended());
        }
        _ => {}
    }
}

/// A certificate of `profile` for `subject_key`, signed by `issuer`, valid
/// from `from` until `until`, seconds since 1970.
///
/// # Errors
///
/// [`Unissued`] where `issuer` is not the kind the profile is signed by, a
/// name is no host's name or outside the project domain, a workload's ID
/// is of another trust domain, the lifetime is not the profile's, or the
/// cryptography refuses.
pub fn issue(
    profile: &Profile<'_>,
    subject_key: &PublicKey,
    issuer: Issuer<'_>,
    from: i64,
    until: i64,
) -> Result<Certificate, Unissued> {
    let said = profile.said();
    signed_as_it_is(profile, &issuer)?;
    lifetime(profile, &issuer, from, until)?;
    named(profile)?;
    let constraints = constrained(profile);
    let addresses: Vec<AlternativeName<'_>>;
    let hosts: Vec<HostName>;
    let single: [AlternativeName<'_>; 1];
    let mut request = Request {
        subject: None,
        serial: Serial::Random,
        from,
        until,
        role: Role::Leaf,
        usage: None,
        names: &[],
        constraints: constraints.as_deref(),
        cross: None,
    };
    of_an_authority(profile, &mut request);
    match *profile {
        Profile::ConstraintAnchor { .. }
        | Profile::CrossCertificate { .. }
        | Profile::Root { .. }
        | Profile::Intermediate { .. } => {}
        Profile::Leaf {
            domain,
            usage,
            names,
        } => {
            hosts = hosts_within(said, domain, names)?;
            addresses = hosts
                .iter()
                .map(|host| AlternativeName::Dns(host.as_str()))
                .collect();
            request.usage = Some(usage.extended());
            request.names = &addresses;
        }
        Profile::Workload { domain, id } => {
            id.clone().of_workload(domain)?;
            single = [AlternativeName::Uri(id.as_str())];
            request.usage = Some(ExtendedKeyUsage::ServerAndClient);
            request.names = &single;
        }
        Profile::Admission { principal } => {
            single = [AlternativeName::Uri(principal)];
            request.usage = Some(ExtendedKeyUsage::Client);
            request.names = &single;
        }
        Profile::Pinned { name } => {
            hosts = vec![HostName::read(name).map_err(|why| Unissued::Name {
                profile: said,
                name: name.to_owned(),
                why,
            })?];
            single = [AlternativeName::Dns(hosts[0].as_str())];
            request.subject = Some(hosts[0].as_str());
            request.names = &single;
        }
        Profile::SecureBootSigner { name } => request.subject = Some(name),
        Profile::ClusterAuthority { name } => {
            request.subject = Some(name);
            request.role = Role::AuthorityAndSigner { path_length: 0 };
        }
        Profile::ClusterUser { name } => {
            request.subject = Some(name);
            request.usage = Some(ExtendedKeyUsage::Client);
        }
        Profile::WorldAuthority { name } => {
            request.subject = Some(name);
            request.serial = Serial::Fixed(1);
            request.role = Role::Authority {
                path_length: Some(0),
            };
        }
        Profile::WorldServer { name, names } => {
            addresses = names
                .iter()
                .map(|name| {
                    name.parse::<IpAddr>()
                        .map_or(AlternativeName::Dns(name), AlternativeName::Address)
                })
                .collect();
            request.subject = Some(name);
            request.usage = Some(ExtendedKeyUsage::Server);
            request.names = &addresses;
        }
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "atomos-pki's profiles are the one caller of the one encoder (decision 0346)"
    )]
    let made = certificate::issue(&request, subject_key, issuer)?;
    Ok(made)
}

/// The certificate a machine's receiver shows for `name` (decision 0098):
/// [`Profile::Pinned`] over `key` -- PKCS #8 in PEM, the key its project
/// made for it -- signed by that key, valid from `now` for a day. A client
/// takes the key, not the certificate.
///
/// # Errors
///
/// [`Unissued`] where the key does not read, `name` is no host's name, or
/// the certificate cannot be signed.
pub fn pinned(name: &str, key: &[u8], now: i64) -> Result<Certificate, Unissued> {
    let key = PrivateKey::read_pem(key)?;
    issue(
        &Profile::Pinned { name },
        &key.public()?,
        Issuer::Itself(&key),
        now,
        now.saturating_add(DAY),
    )
}

/// An administrator's credential for one connection (decision 0098): a key
/// of the moment, of the policy's kind, and [`Profile::Admission`] over it
/// for `asked`, issued by the administrator's own key `issuer`.
///
/// # Errors
///
/// [`Unissued`] where the lifetime is longer than a receiver takes, the
/// principal is empty, or the key or the certificate cannot be made.
pub fn admitted(issuer: &PrivateKey, asked: &Asked<'_>) -> Result<Credential, Unissued> {
    let key = key(KeyKind::Admission)?;
    let certificate = issue(
        &Profile::Admission {
            principal: asked.principal,
        },
        &key.public()?,
        Issuer::Named(asked.administrator, issuer),
        asked.from,
        asked.until,
    )?;
    Ok(Credential::new(&certificate, key)?)
}

/// The credential [`admitted`] gives for `asked`, issued by the Ed25519 key
/// `issuer` is -- PKCS #8 in PEM, a machine's own key --, read, used and let
/// go here: a program that holds such a key in a file reaches its one
/// connection without naming a private key itself.
///
/// # Errors
///
/// [`Unissued::AdmittingKind`] where the key is of another kind, before
/// anything is issued; [`Unissued::Cryptography`] where it does not read;
/// what [`admitted`] refuses.
pub fn admitted_by(issuer: &[u8], asked: &Asked<'_>) -> Result<Credential, Unissued> {
    let key = PrivateKey::read_pem(issuer)?;
    if key.kind() != Some(Kind::Ed25519) {
        return Err(Unissued::AdmittingKind);
    }
    admitted(&key, asked)
}

/// Whether a profile that names its one subject by a text -- an
/// admission's principal, a cluster's user -- names someone.
fn named(profile: &Profile<'_>) -> Result<(), Unissued> {
    match profile {
        Profile::Admission { principal: name } | Profile::ClusterUser { name }
            if name.is_empty() =>
        {
            Err(Unissued::Nameless {
                profile: profile.said(),
            })
        }
        _ => Ok(()),
    }
}

/// Whether `issuer` is the kind `profile` is signed by.
fn signed_as_it_is(profile: &Profile<'_>, issuer: &Issuer<'_>) -> Result<(), Unissued> {
    let (wanted, held) = profile.signed_by(issuer);
    if !held {
        return Err(Unissued::Issuer {
            profile: profile.said(),
            wanted,
        });
    }
    // A leaf is its usage's; a workload's SVID both ends', the peers'.
    let usage = match profile {
        Profile::Leaf { usage, .. } => Some(*usage),
        Profile::Workload { .. } => Some(Usage::Peering),
        _ => None,
    };
    if let (Some(usage), Issuer::Authority(above, _)) = (usage, issuer)
        && above.extended_key_usage() != Some(usage.extended())
    {
        return Err(Unissued::Usage {
            profile: profile.said(),
            group: usage.group(),
        });
    }
    Ok(())
}

/// `names` as host names the project domain permits, each once in their
/// order; at least one.
fn hosts_within(
    profile: &'static str,
    domain: &ProjectDomain,
    names: &[&str],
) -> Result<Vec<HostName>, Unissued> {
    if names.is_empty() {
        return Err(Unissued::Nameless { profile });
    }
    let mut hosts: Vec<HostName> = Vec::with_capacity(names.len());
    for name in names {
        if name.parse::<IpAddr>().is_ok() {
            return Err(Unissued::Address {
                name: (*name).to_owned(),
            });
        }
        let host = HostName::read(name).map_err(|why| Unissued::Name {
            profile,
            name: (*name).to_owned(),
            why,
        })?;
        if !domain.permits(host.as_str()) {
            return Err(Unissued::Outside {
                name: host.as_str().to_owned(),
                domain: domain.as_str().to_owned(),
            });
        }
        if !hosts.contains(&host) {
            hosts.push(host);
        }
    }
    Ok(hosts)
}

/// Whether `from` to `until` is a lifetime `profile` allows, issued by
/// `issuer`.
fn lifetime(
    profile: &Profile<'_>,
    issuer: &Issuer<'_>,
    from: i64,
    until: i64,
) -> Result<(), Unissued> {
    let refused = |why: String| Unissued::Lifetime {
        profile: profile.said(),
        from,
        until,
        why,
    };
    if until < from {
        return Err(refused("it would end before it begins".to_owned()));
    }
    // Past every bound where it does not fit in an i64.
    let span = until.saturating_sub(from);
    let policy = policy::INTERNAL_CERTIFICATES;
    match profile {
        Profile::Root { .. }
        | Profile::ClusterAuthority { .. }
        | Profile::ConstraintAnchor { .. } => {
            if until > policy.root_latest {
                return Err(refused(format!(
                    "a root ends on {} at the latest, when NIST IR 8547 ends its algorithm",
                    policy.root_latest_day
                )));
            }
            if span > policy.root_days.saturating_mul(DAY) {
                return Err(refused(format!(
                    "a root lives {} days at the most",
                    policy.root_days
                )));
            }
        }
        Profile::Intermediate { .. } | Profile::ClusterUser { .. } => {
            if span > policy.intermediate_days.saturating_mul(DAY) {
                return Err(refused(format!(
                    "{} lives {} days at the most",
                    profile.said(),
                    policy.intermediate_days
                )));
            }
        }
        Profile::Admission { .. } => {
            if span > admission::LONGEST {
                return Err(refused(format!(
                    "an admission lives {} seconds at the most, all a receiver takes",
                    admission::LONGEST
                )));
            }
        }
        Profile::Leaf { .. }
        | Profile::Workload { .. }
        | Profile::Pinned { .. }
        | Profile::SecureBootSigner { .. }
        | Profile::WorldAuthority { .. }
        | Profile::WorldServer { .. } => {}
        Profile::CrossCertificate { of, .. } => {
            let (begins, ends) = (of.not_before()?, of.not_after()?);
            if from < begins || until > ends {
                return Err(refused(format!(
                    "a cross-certificate lies within its authority's own dates, {begins} to {ends}"
                )));
            }
        }
    }
    if let (
        Profile::Intermediate { .. }
        | Profile::Leaf { .. }
        | Profile::Workload { .. }
        | Profile::ClusterUser { .. }
        | Profile::CrossCertificate { .. },
        Issuer::Authority(above, _),
    ) = (profile, issuer)
    {
        let ends = above.not_after()?;
        if until > ends {
            return Err(refused(format!(
                "it would outlive its issuer, which ends at {ends}"
            )));
        }
    }
    Ok(())
}
