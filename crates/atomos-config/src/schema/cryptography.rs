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
//!     protocol: tls
//!     allows: classical_key_agreement
//!   - server: ssh://legacy.example.net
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
//! Each exception is for one protocol, `protocol`: TLS -- what HTTPS, NTS's key
//! exchange and every other client of `atomos_cryptography::tls` speak --
//! or SSH, the machine's own OpenSSH client, which asks the one server an
//! exception over SSH names for the classical exchanges, ciphers and MACs
//! after the register's, in a `Host` block of the server's name in
//! `/etc/ssh/ssh_config`. One form for both, a field for the protocol: the
//! address says it where it has a scheme (`https://`, `ssh://`), and a
//! server's exception whose address has none is refused until `protocol` says
//! it -- an exception for a server's HTTPS never opens its SSH, nor the
//! other way. A site the machines serve is served over TLS alone.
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
    /// The server the machines' clients ask, by its host name.
    #[serde(default)]
    pub server: Option<Spanned<String>>,
    /// The site the machines serve, by the name a visitor asks for.
    #[serde(default)]
    pub served: Option<Spanned<String>>,
    /// The protocol it is for, where the address's scheme does not say it.
    #[serde(default)]
    pub protocol: Option<Spanned<Over>>,
    /// What it allows there.
    pub allows: Spanned<Allows>,
}

/// The protocol an exception is for, by the word the project's file
/// writes, or by its address's scheme ([`Over::scheme`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Over {
    /// TLS: every client of `atomos_cryptography::tls`, and the servers of
    /// atomos's that serve the outside.
    Tls,
    /// SSH: the machine's own OpenSSH client.
    Ssh,
}

impl Over {
    /// Its word, as `protocol` writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Tls => "tls",
            Self::Ssh => "ssh",
        }
    }

    /// Its name in a sentence.
    #[must_use]
    pub const fn said(self) -> &'static str {
        match self {
            Self::Tls => "TLS",
            Self::Ssh => "SSH",
        }
    }

    /// The protocol an address's scheme says: `https` TLS, `ssh` SSH;
    /// none for another.
    #[must_use]
    pub fn scheme(scheme: &str) -> Option<Self> {
        match scheme {
            "https" => Some(Self::Tls),
            "ssh" => Some(Self::Ssh),
            _ => None,
        }
    }
}

/// An exception's address read: its scheme, where it has one, and its
/// host -- the address itself where it has no `://`.
#[must_use]
pub fn address(written: &str) -> (Option<&str>, &str) {
    written
        .split_once("://")
        .map_or((None, written), |(scheme, host)| (Some(scheme), host))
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
        let (server, served, protocol, allows) = match None::<&Self> {
            Some(Self {
                server,
                served,
                protocol,
                allows,
            }) => (Some(server), Some(served), Some(protocol), Some(allows)),
            None => (None, None, None, None),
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
                    "The server the machines' clients ask, by its host name in lower case or \
                        its IPv4 address, with the scheme of the protocol before it where it \
                        says it: `s3.storage.example.net`, `ssh://legacy.example.net`.",
                ),
                Field::of(
                    served,
                    "served",
                    Kind::Fact,
                    Absence::Nothing(
                        "none: one of `server` and `served` is written -- without it, the \
                            exception is a server's",
                    ),
                    "The site the machines serve, by the host name its visitors ask for and its \
                        certificate is for.",
                ),
                Field::of(
                    protocol,
                    "protocol",
                    Kind::Fact,
                    Absence::Derived(
                        "from the address's scheme -- `https://` TLS, `ssh://` SSH -- and a \
                            site's TLS; a server's address without a scheme is refused without \
                            it",
                    ),
                    "The protocol the exception is for, and no other: `tls` or `ssh`.",
                ),
                Field::of(
                    allows,
                    "allows",
                    Kind::Fact,
                    Absence::Refused(
                        "what the server or site is let in with -- `classical_key_agreement` or \
                            `tls_1_2`, a site's never `tls_1_2`",
                    ),
                    "What it allows there, below atomos's cryptography: a classical key exchange, \
                        or TLS 1.2 -- a server's over TLS alone.",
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
                    TLS 1.3, for a peer with no post-quantum exchange; over SSH, the classical \
                    exchanges after the post-quantum one, and AES-128-GCM or AES in CTR mode \
                    beside HMAC-SHA-256.",
            },
            Word {
                word: Self::Tls12.allowance().word(),
                help: "TLS 1.2 as well, its key agreed by ECDHE in one of those groups, for a \
                    server that speaks nothing newer: over TLS alone, as SSH has no TLS 1.2 -- \
                    an exception over SSH allows `classical_key_agreement`.",
            },
        ]))
    };
}

impl Shaped for Over {
    const SHAPE: Shape = {
        let (Some(Self::Tls | Self::Ssh) | None) = None::<Self>;
        Shape::Value(Value::Word(&[
            Word {
                word: Self::Tls.word(),
                help: "TLS: HTTPS, NTS's key exchange, and every other client and server of \
                    atomos's that speaks it.",
            },
            Word {
                word: Self::Ssh.word(),
                help: "SSH: the machine's own OpenSSH client, towards that server alone.",
            },
        ]))
    };
}

impl CryptographicException {
    /// The name it is for, as written, and whether it is a server's -- a
    /// site's otherwise; none where it names neither, which [`validate`]
    /// refuses.
    pub(crate) fn named(&self) -> Option<(&Spanned<String>, bool)> {
        self.server
            .as_ref()
            .map(|server| (server, true))
            .or_else(|| self.served.as_ref().map(|served| (served, false)))
    }

    /// The host it is for: its address without the scheme.
    #[must_use]
    pub fn host(&self) -> Option<&str> {
        self.named().map(|(name, _)| address(&name.value).1)
    }

    /// The protocol it is for: its address's scheme's, else `protocol`'s, else
    /// TLS for a site; none for a server whose address and `protocol` say
    /// none, which [`validate`] refuses.
    #[must_use]
    pub fn over(&self) -> Option<Over> {
        let (name, server) = self.named()?;
        address(&name.value)
            .0
            .and_then(Over::scheme)
            .or_else(|| self.protocol.as_ref().map(|protocol| protocol.value))
            .or((!server).then_some(Over::Tls))
    }
}

/// `exceptions`, as the project's file at `path` writes them: each names
/// one server or one site -- a host name in lower case, or a server's IPv4
/// address, never a wildcard or a network; a site by the host name its
/// certificate is for -- and the one protocol it is for, by its address's
/// scheme or by `protocol`, a site's TLS alone; no host twice for one
/// protocol; a site never TLS 1.2, which no server of atomos's speaks, and
/// SSH never, which has none; and no server atomos approves itself over
/// TLS, nor one of `time_servers` -- the project's, and those atomos
/// recommends -- which no exception changes.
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
                       the protocol by its scheme or `protocol`, and `allows`"
                .to_owned(),
            found,
            remedy: remedy.to_owned(),
        }
        .at())
    };
    let mut seen: Vec<(&str, bool, Option<Over>, u64)> = Vec::new();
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
        let (scheme, host) = address(&name.value);
        if let Some(scheme) = scheme.filter(|scheme| Over::scheme(scheme).is_none()) {
            return refuse(
                field,
                at(name),
                format!("{scheme}:// is no scheme an exception reads"),
                format!("{:?}", name.value),
                "write `https://` before the host for TLS or `ssh://` for SSH, or the host alone \
                 and the protocol in `protocol`",
            );
        }
        if !Exceptions::nameable(host) {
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
        let protocol = exception.over();
        let own = || atomos_own(host, time_servers);
        if let Some((field, location, problem, found, remedy)) = if !server {
            site_refused(name, &exception.allows, found)
        } else if protocol == Some(Over::Ssh) {
            None
        } else {
            own().map(|(problem, remedy)| ("server", at(name), problem, found, remedy))
        } {
            return refuse(field, location, problem, found, remedy);
        }
        if let Some((field, location, problem, found, remedy)) =
            unspoken(exception, name, server, protocol)
        {
            return refuse(field, location, problem, found, remedy);
        }
        if let Some((_, _, _, line)) = seen
            .iter()
            .find(|(seen, kind, over, _)| *seen == host && *kind == server && *over == protocol)
        {
            return refuse(
                field,
                at(name),
                format!("{host} is excepted already, at line {line}"),
                format!("{:?}", name.value),
                "one exception a name and a protocol: what it allows is the most the host needs",
            );
        }
        seen.push((host, server, protocol, name.defined.line()));
    }
    Ok(())
}

/// What a refusal says: its field, where, the problem, what was found,
/// and the remedy.
type Refusal = (
    &'static str,
    crate::error::Location,
    String,
    String,
    &'static str,
);

/// Why `exception`, named `name` -- a server's where `server` -- cannot be
/// for `protocol`, the one [`CryptographicException::over`] reads: a
/// server's of no protocol, whose address has no scheme and which says no
/// `protocol`; a scheme and an `protocol` that disagree; a site over SSH, which no
/// server of atomos's serves a site by; and TLS 1.2 over SSH, which has
/// none.
fn unspoken(
    exception: &CryptographicException,
    name: &Spanned<String>,
    server: bool,
    protocol: Option<Over>,
) -> Option<Refusal> {
    let Some(protocol) = protocol else {
        return Some((
            "protocol",
            at(name),
            format!("the exception for {} says no protocol", name.value),
            "neither a scheme nor `protocol`".to_owned(),
            "say the one protocol it is for -- `protocol: tls` or `protocol: ssh`, or the address with \
             its scheme, `https://` or `ssh://` -- so that an exception for a server's HTTPS \
             never opens its SSH",
        ));
    };
    if let Some(over) = exception
        .protocol
        .as_ref()
        .filter(|over| over.value != protocol)
    {
        return Some((
            "protocol",
            at(over),
            format!(
                "`protocol: {}` for an address whose scheme says {}",
                over.value.word(),
                protocol.said()
            ),
            over.value.word().to_owned(),
            "write one exception a protocol: the scheme says it already, so take `protocol` out",
        ));
    }
    if protocol == Over::Ssh && !server {
        return Some((
            "protocol",
            at(name),
            format!("a site over SSH, {}", name.value),
            Over::Ssh.word().to_owned(),
            "name a site over TLS alone: no server of atomos's serves a site over SSH, whose \
             server, sshd, is held to the register's lists for every visitor",
        ));
    }
    (protocol == Over::Ssh && exception.allows.value == Allows::Tls12).then(|| {
        (
            "allows",
            at(&exception.allows),
            format!("TLS 1.2 over SSH, for {}", name.value),
            Allows::Tls12.allowance().word().to_owned(),
            "allow `classical_key_agreement` over SSH: SSH has no TLS 1.2, and its classical \
             exchanges, ciphers and MACs are what that allows",
        )
    })
}

/// Why the exception for the site `name` -- its host, the address without
/// a scheme -- allowing `allows`, cannot be:
/// its field, where, the problem, what was found -- `found`, or the
/// allowance -- and the remedy -- an address, which no
/// site's certificate is for, or TLS 1.2, which no server of atomos's
/// speaks.
fn site_refused(
    name: &Spanned<String>,
    allows: &Spanned<Allows>,
    found: String,
) -> Option<Refusal> {
    let host = address(&name.value).1;
    if host.parse::<core::net::Ipv4Addr>().is_ok() {
        return Some((
            "served",
            at(name),
            format!("{host} is an address, which no site's certificate is for"),
            found,
            "name the site by the host name its certificate is for -- the server reads its \
             exception by that name",
        ));
    }
    (allows.value == Allows::Tls12).then(|| {
        (
            "allows",
            at(allows),
            format!("TLS 1.2 for the site {host}, which no server of atomos's speaks"),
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
/// An exception over SSH is none of Unbound's: it stands.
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
        .filter(|exception| exception.over() == Some(Over::Tls))
        .filter_map(|exception| exception.server.as_ref())
        .find(|server| {
            let host = address(&server.value).1;
            host == proven.value || dns.upstream.iter().any(|resolver| resolver.value == host)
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
            address(&server.value).1,
            proven.value
        ),
        expected: "an exception for a server that is none of the machine's resolvers".to_owned(),
        found: format!("{:?}", server.value),
        remedy: "take the exception out, and name resolvers that agree a hybrid key agreement \
                 with ML-KEM -- X25519MLKEM768 or SecP384r1MLKEM1024 -- over TLS"
            .to_owned(),
    }
    .at())
}

/// The policy's declared exceptions over TLS `exceptions` say, as the build
/// hands them to the machine's clients of TLS: an exception over SSH is
/// none of theirs.
#[must_use]
pub fn declared(exceptions: &[CryptographicException]) -> Vec<DeclaredException> {
    exceptions
        .iter()
        .filter(|exception| exception.over() == Some(Over::Tls))
        .filter_map(|exception| {
            let (_, server) = exception.named()?;
            let name = exception.host()?.to_owned();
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

/// The servers the project's exceptions over SSH name, each by its host:
/// those the machine's own SSH client asks for the classical exchanges,
/// ciphers and MACs after the register's.
#[must_use]
pub fn over_ssh(exceptions: &[CryptographicException]) -> Vec<&str> {
    exceptions
        .iter()
        .filter(|exception| exception.server.is_some() && exception.over() == Some(Over::Ssh))
        .filter_map(CryptographicException::host)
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
            let host = exception.host()?;
            let allowance = exception.allows.value.allowance();
            // An exception over SSH is a finding of its own, by its own
            // subject and facts: an acknowledgement of a server's TLS never
            // answers for its SSH, nor the other way.
            let ssh = exception.over() == Some(Over::Ssh);
            let (field, whom) = if server {
                ("server", format!("the server {host}"))
            } else {
                ("served", format!("a visitor of {host}"))
            };
            let (subject, over, by) = if ssh {
                (
                    format!("ssh://{host}"),
                    "; protocol: ssh",
                    " over SSH -- the classical exchanges after the post-quantum one, and \
                     AES-128-GCM or AES in CTR mode beside HMAC-SHA-256 --",
                )
            } else {
                (host.to_owned(), "", "")
            };
            let what = match allowance {
                Allowance::ClassicalKeyAgreement => "a key agreed in a classical group alone",
                Allowance::Tls12 => "TLS 1.2, its key agreed in a classical group",
            };
            Some(
                Warning::held(
                    &warnings::OLDER_CRYPTOGRAPHY_EXCEPTED,
                    format!("{field}: {host}; allows: {}{over}", allowance.word()),
                    format!(
                        "every machine of the project agrees {what} with {whom}{by} \
                         ({FIELD}, line {}): {}",
                        name.defined.line(),
                        allowance.cost()
                    ),
                )
                .of(subject)
                .at(format!("{FIELD}.{field}"), at(name)),
            )
        })
        .collect()
}
