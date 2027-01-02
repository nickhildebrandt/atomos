// SPDX-License-Identifier: Apache-2.0

//! The project's declared cryptographic exceptions (decision 0066 as
//! amended by D-20261227-1555-8 and D-20261227-2253-12, Q-412): each one
//! server its machines' clients ask, or one site they serve, that speaks
//! nothing atomos agrees -- no post-quantum key exchange, or nothing newer
//! than TLS 1.2 -- named, with what it allows there.
//!
//! ```yaml
//! cryptographic_exceptions:
//!   - server: s3.storage.example.net
//!     allows: classical_key_agreement
//! acknowledge:
//!   - warning: older-cryptography-excepted
//!     subject: s3.storage.example.net
//!     digest: <the digest its refusal says>
//!     because: the offsite store's S3 has no post-quantum exchange yet
//! ```
//!
//! An exception is what a person adds, for a system of theirs or of their
//! choice. What atomos itself fetches is approved in the product
//! (`atomos_cryptography::approved`), and a time server is asked by NTS at
//! its category's minimum, which no exception changes: an exception naming
//! either is refused, as it would let in nothing (the owner's answer of
//! 2026-12-29 to he-1). So is one naming a resolver a machine asks over
//! TLS ([`for_a_resolver`]): Unbound asks every resolver at one level.
//!
//! A site the machines serve is named the same way, `served:` and the name
//! its visitors ask for -- the name its certificate is for, which the
//! servers of atomos's that serve the outside read (today the clock's NTS
//! key exchange, `atomos-time serve`). It allows a classical key alone:
//! NTS's key exchange is TLS 1.3's alone (RFC 8915 section 3), so no
//! server of atomos's speaks TLS 1.2. One form for both directions, a name
//! each: no exception for a machine, a network or every server. Each is held until the project acknowledges it
//! ([`raised`], `older-cryptography-excepted`), as every risk is, and its
//! finding says the cost in plain words. Without one, a connection to such
//! a server is refused, and the refusal names the server, what it offered
//! and this field. Every machine of the project applies them all: the build
//! writes them into the machine's file of exceptions, which each client of
//! the machine's reads (`atomos_cryptography::tls::Exceptions`).

use atomos_cryptography::approved::{APPROVED, PUBLIC_TIME};
use atomos_cryptography::policy::{Allowance, DeclaredException, Named};
use atomos_cryptography::tls::Exceptions;
use atomos_yaml::Spanned;
use serde::Deserialize;

use super::Config;
use super::at;
use super::registry::{Absence, Block, Described, Field, Kind, Shape, Shaped, Value, Word};
use crate::error::Error;
use crate::warnings::{self, Warning};

/// The field, as the project's file writes it.
const FIELD: &str = "cryptographic_exceptions";

/// One declared exception, as the project's file writes it: `server` or
/// `served`, and `allows`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CryptographicException {
    /// Described in [`Self::BLOCK`] as `server`.
    #[serde(default)]
    pub server: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `served`.
    #[serde(default)]
    pub served: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `allows`.
    pub allows: Spanned<Allows>,
}

/// What an exception allows, by the word the project's file writes
/// ([`Allowance::word`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Allows {
    /// [`Allowance::ClassicalKeyAgreement`].
    ClassicalKeyAgreement,
    /// [`Allowance::Tls12`].
    #[serde(rename = "tls_1_2")]
    Tls12,
}

impl Allows {
    /// The policy's allowance.
    #[must_use]
    pub const fn allowance(self) -> Allowance {
        match self {
            Self::ClassicalKeyAgreement => Allowance::ClassicalKeyAgreement,
            Self::Tls12 => Allowance::Tls12,
        }
    }
}

impl Described for CryptographicException {
    const BLOCK: &'static Block = {
        let (server, served, allows) = match None::<&Self> {
            Some(Self {
                server,
                served,
                allows,
            }) => (Some(server), Some(served), Some(allows)),
            None => (None, None, None),
        };
        &Block {
            name: "CryptographicException",
            help: "One server or one site that speaks nothing atomos agrees, named with what it \
                allows there.",
            closed: true,
            fields: &[
                Field::of(
                    server,
                    "server",
                    Kind::Fact,
                    Absence::Nothing(
                        "none: one of `server` and `served` is written -- without it, the \
                            exception is a site's",
                    ),
                    "The one server the project's machines ask that a cryptographic exception is \
                        for, by its host name in lower case or its IPv4 address: \
                        `s3.storage.example.net`.",
                )
                .naming("a host name or an IPv4 address"),
                Field::of(
                    served,
                    "served",
                    Kind::Fact,
                    Absence::Nothing(
                        "none: one of `server` and `served` is written -- without it, the \
                            exception is a server's",
                    ),
                    "The one site the project's machines serve that a cryptographic exception is \
                        for, by the host name its visitors ask for and its certificate is for.",
                )
                .naming("a host name"),
                Field::of(
                    allows,
                    "allows",
                    Kind::Fact,
                    Absence::Refused(
                        "what the server or site is let in with -- `classical_key_agreement` or \
                            `tls_1_2`, a site's never `tls_1_2`",
                    ),
                    "What a cryptographic exception lets its server or site in with, below \
                        atomos's cryptography: `classical_key_agreement`, or `tls_1_2` for a \
                        server alone.",
                ),
            ],
        }
    };
}

impl Shaped for Allows {
    const SHAPE: Shape = {
        let (Some(Self::ClassicalKeyAgreement | Self::Tls12) | None) = None::<Self>;
        Shape::Value(Value::Word(&[
            Word {
                word: Self::ClassicalKeyAgreement.allowance().word(),
                help: "A key agreed in a classical group alone -- X25519, P-384 or P-256 -- under \
                    TLS 1.3, for a peer with no post-quantum exchange.",
            },
            Word {
                word: Self::Tls12.allowance().word(),
                help: "TLS 1.2 as well, its key agreed by ECDHE in one of those groups, for a \
                    server that speaks nothing newer.",
            },
        ]))
    };
}

impl CryptographicException {
    /// The name it is for, and whether it is a server's -- a site's
    /// otherwise; none where it names neither, which [`validate`] refuses.
    pub(crate) fn named(&self) -> Option<(&Spanned<String>, bool)> {
        self.server
            .as_ref()
            .map(|server| (server, true))
            .or_else(|| self.served.as_ref().map(|served| (served, false)))
    }
}

/// `exceptions`, as the project's file at `path` writes them: each names
/// one server or one site -- a host name in lower case, or a server's IPv4
/// address, never a wildcard or a network; a site by the host name its
/// certificate is for -- no name twice, and a site never TLS 1.2, which no
/// server of atomos's speaks; and no server atomos approves itself, nor one
/// of `time_servers` -- the project's, and those atomos recommends -- which
/// no exception changes.
///
/// # Errors
///
/// [`Error`] at the first that does not.
pub fn validate(
    path: &str,
    exceptions: &[CryptographicException],
    time_servers: &[&str],
) -> Result<(), Error> {
    let refuse = |field: &str, location, problem: String, found: String, remedy: &str| {
        Err(crate::error::Invalid {
            path: path.to_owned(),
            location,
            field: format!("{FIELD}.{field}"),
            problem,
            expected: "`server` or `served`, one host name in lower case or one IPv4 address, \
                       and `allows`"
                .to_owned(),
            found,
            remedy: remedy.to_owned(),
        }
        .at())
    };
    let mut seen: Vec<(&str, bool, u64)> = Vec::new();
    for exception in exceptions {
        let (name, server) = match (&exception.server, &exception.served) {
            (Some(_), Some(served)) => {
                return refuse(
                    "served",
                    at(served),
                    "a server and a served name in one exception".to_owned(),
                    format!("{:?}", served.value),
                    "write each as an exception of its own: one names a server the machines \
                     ask, the other a site they serve",
                );
            }
            (None, None) => {
                return refuse(
                    "allows",
                    at(&exception.allows),
                    "an exception that names no server and no served name".to_owned(),
                    "neither".to_owned(),
                    "name the one server or the one site it is for: an exception is never for \
                     every server",
                );
            }
            (Some(server), None) => (server, true),
            (None, Some(served)) => (served, false),
        };
        let field = if server { "server" } else { "served" };
        if !Exceptions::nameable(&name.value) {
            return refuse(
                field,
                at(name),
                format!(
                    "{:?} is no host name in lower case and no IPv4 address",
                    name.value
                ),
                format!("{:?}", name.value),
                "name one host -- s3.storage.example.net, or a device's 192.0.2.7 -- in lower \
                 case: no wildcard and no network, so that an exception lets in that host and no \
                 other",
            );
        }
        let found = format!("{:?}", name.value);
        let own = || atomos_own(&name.value, time_servers);
        if let Some((field, location, problem, found, remedy)) = if server {
            own().map(|(problem, remedy)| ("server", at(name), problem, found, remedy))
        } else {
            site_refused(name, &exception.allows, found)
        } {
            return refuse(field, location, problem, found, remedy);
        }
        if let Some((_, _, line)) = seen
            .iter()
            .find(|(seen, kind, _)| *seen == name.value && *kind == server)
        {
            return refuse(
                field,
                at(name),
                format!("{} is excepted already, at line {line}", name.value),
                format!("{:?}", name.value),
                "one exception a name: what it allows is the most the host needs",
            );
        }
        seen.push((&name.value, server, name.defined.line()));
    }
    Ok(())
}

/// Why the exception for the site `name`, allowing `allows`, cannot be:
/// its field, where, the problem, what was found -- `found`, or the
/// allowance -- and the remedy -- an address, which no
/// site's certificate is for, or TLS 1.2, which no server of atomos's
/// speaks.
fn site_refused(
    name: &Spanned<String>,
    allows: &Spanned<Allows>,
    found: String,
) -> Option<(
    &'static str,
    crate::error::Location,
    String,
    String,
    &'static str,
)> {
    if name.value.parse::<core::net::Ipv4Addr>().is_ok() {
        return Some((
            "served",
            at(name),
            format!(
                "{} is an address, which no site's certificate is for",
                name.value
            ),
            found,
            "name the site by the host name its certificate is for -- the server reads its \
             exception by that name",
        ));
    }
    (allows.value == Allows::Tls12).then(|| {
        (
            "allows",
            at(allows),
            format!(
                "TLS 1.2 for the site {}, which no server of atomos's speaks",
                name.value
            ),
            Allows::Tls12.allowance().word().to_owned(),
            "allow `classical_key_agreement` for a site: the servers of atomos's that serve the \
             outside speak TLS 1.3 alone, as NTS's key exchange must (RFC 8915 section 3)",
        )
    })
}

/// Why an exception for the server `host` would let in nothing, and what
/// to do, where it would: a server atomos approves itself, or a time
/// server -- one of `time_servers` or one atomos recommends -- which NTS
/// asks at its category's minimum whatever is declared.
fn atomos_own(host: &str, time_servers: &[&str]) -> Option<(String, &'static str)> {
    if let Some(approved) = APPROVED.iter().find(|approved| approved.names(host)) {
        return Some((
            format!(
                "{host} is a server atomos approves itself, for {}: it is asked as `{}` with no \
                 exception",
                approved.need.said(),
                approved.allows.word()
            ),
            "take the exception out: what atomos itself fetches is approved in the product, \
             with its reason, and is no project's to declare",
        ));
    }
    (time_servers.contains(&host) || PUBLIC_TIME.servers.contains(&host)).then(|| {
        (
            format!(
                "{host} is a time server, which NTS asks as `{}` at the least -- the \
                 post-quantum groups first -- and no exception changes",
                PUBLIC_TIME.minimum.word()
            ),
            "take the exception out: a time server's key exchange is its category's, set in \
             the product",
        )
    })
}

/// An exception for a resolver the machine `config` asks over TLS -- one of
/// `dns.upstream`, or the name they prove -- refused at its line: the
/// resolver program, Unbound, asks every resolver at one level, in one TLS
/// context, and reads no exception, so one for a resolver would be
/// accepted and never applied (the coordinator's ruling of 2026-12-30).
///
/// # Errors
///
/// [`Error`] at the first exception that names one.
pub fn for_a_resolver(path: &str, config: &Config) -> Result<(), Error> {
    let Some(dns) = config.dns.as_ref().map(|block| &block.value) else {
        return Ok(());
    };
    let Some(proven) = dns.proven_name() else {
        return Ok(());
    };
    let Some(server) = config
        .cryptographic_exceptions
        .iter()
        .filter_map(|exception| exception.server.as_ref())
        .find(|server| {
            server.value == proven.value
                || dns
                    .upstream
                    .iter()
                    .any(|resolver| resolver.value == server.value)
        })
    else {
        return Ok(());
    };
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(server),
        field: format!("{FIELD}.server"),
        problem: format!(
            "{} is a resolver the machine asks over TLS ({}), and the resolver program asks \
             every resolver at one level, in one TLS context: an exception for one of them \
             would be accepted and never applied",
            server.value, proven.value
        ),
        expected: "an exception for a server that is none of the machine's resolvers".to_owned(),
        found: format!("{:?}", server.value),
        remedy: "take the exception out, and name resolvers that agree a hybrid key agreement \
                 with ML-KEM -- X25519MLKEM768 or SecP384r1MLKEM1024 -- over TLS"
            .to_owned(),
    }
    .at())
}

/// The policy's declared exceptions `exceptions` say, as the build hands
/// them to the machine's clients.
#[must_use]
pub fn declared(exceptions: &[CryptographicException]) -> Vec<DeclaredException> {
    exceptions
        .iter()
        .filter_map(|exception| {
            let (name, server) = exception.named()?;
            let name = name.value.clone();
            Some(DeclaredException {
                named: if server {
                    Named::Server(name)
                } else {
                    Named::Site(name)
                },
                allows: exception.allows.value.allowance(),
            })
        })
        .collect()
}

/// A finding for each exception the project declares, held until the
/// project acknowledges it for its name: what it lets in, and what that
/// costs, in plain words.
#[must_use]
pub fn raised(config: &Config) -> Vec<Warning> {
    config
        .cryptographic_exceptions
        .iter()
        .filter_map(|exception| {
            let (name, server) = exception.named()?;
            let allowance = exception.allows.value.allowance();
            let (field, whom) = if server {
                ("server", format!("the server {}", name.value))
            } else {
                ("served", format!("a visitor of {}", name.value))
            };
            let what = match allowance {
                Allowance::ClassicalKeyAgreement => "a key agreed in a classical group alone",
                Allowance::Tls12 => "TLS 1.2, its key agreed in a classical group",
            };
            Some(
                Warning::held(
                    &warnings::OLDER_CRYPTOGRAPHY_EXCEPTED,
                    format!("{field}: {}; allows: {}", name.value, allowance.word()),
                    format!(
                        "every machine of the project agrees {what} with {whom} \
                         ({FIELD}, line {}): {}",
                        name.defined.line(),
                        allowance.cost()
                    ),
                )
                .of(name.value.clone())
                .at(format!("{FIELD}.{field}"), at(name)),
            )
        })
        .collect()
}
