// SPDX-License-Identifier: Apache-2.0

//! `DynDNS`: the instance's domain kept pointing at the machine's public address
//! (Q-019, Q-135).
//!
//! ```yaml
//! dyndns:
//!   dyndns2: https://dyndns.example.net/nic/update   # or rfc2136: <server>
//!   username: office
//!   password: vault:dyndns       # rfc2136: key_name, key: vault:...
//!   address_from: https://checkip.example.net   # only behind NAT
//! ```
//!
//! The name kept is the instance's `domain`, which is no field here. The
//! address is the exposed network's own, noticed as it changes -- or, behind
//! somebody else's NAT, whatever `address_from` answers, asked every
//! [`EVERY`] seconds: atomos's standard and the providers' etiquette, asked
//! often and updated only on a change, which no field changes (Q-518).

use atomos_cryptography::policy;
use atomos_yaml::Spanned;
use serde::Deserialize;

use super::removed::{DyndnsEvery, Removed};
use super::{VaultRef, at};
use crate::error::Error;
use crate::schema::registry::{Absence, Block, Described, Field, Kind};

/// How often `address_from` is asked, in seconds: every five minutes, the
/// standard.
pub const EVERY: u32 = 300;

/// Where the program is on the target: shipped beside `atomos` as the keyring
/// is, and put into the image by the build (decision 0038).
pub const PROGRAM: &str = atomos_programs::DYNDNS.path;

/// Where the build writes what the program is told: names, never a secret.
pub const SETTINGS: &str = "/etc/atomos/dyndns";

/// Its unit.
pub const UNIT: &str = "atomos-dyndns.service";

/// The credential the keyring gives the unit: the password, or the key.
pub const CREDENTIAL: &str = "secret";

/// How the record is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// The `nic/update` request of `DynDNS` and the providers that took it up:
    /// HTTPS, a user name and a password.
    Dyndns2,
    /// A DNS UPDATE (RFC 2136) to the zone's primary server, signed with a
    /// shared key (TSIG, RFC 8945).
    Rfc2136,
}

impl Protocol {
    /// As the configuration writes it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Dyndns2 => "dyndns2",
            Self::Rfc2136 => "rfc2136",
        }
    }

    /// The protocol `written` names, as [`Protocol::word`] writes it.
    #[must_use]
    pub fn named(written: &str) -> Option<Self> {
        [Self::Dyndns2, Self::Rfc2136]
            .into_iter()
            .find(|protocol| protocol.word() == written)
    }
}

/// Where an `https://` URL the block writes -- dyndns2's update, and
/// `address_from` -- is reached: its host, in lower case, its port, 443 where
/// it names none, and the path asked for there, `/` where it names none. None
/// for what is no such URL, which the block's check refuses.
#[must_use]
pub fn url_at(url: &str) -> Option<(String, u16, String)> {
    let rest = url.strip_prefix("https://")?;
    let at = rest.find(['/', '?']).unwrap_or(rest.len());
    let path = match &rest[at..] {
        "" => "/".to_owned(),
        query if query.starts_with('?') => format!("/{query}"),
        path => path.to_owned(),
    };
    let (host, port) = host_and_port(&rest[..at], 443)?;
    Some((host, port, path))
}

/// Where `rfc2136`'s zone's primary server is reached: its host, in lower
/// case, and its port -- where it names none, DNS over TLS's
/// ([`atomos_dns::TLS_PORT`], RFC 7858 section 3.1): an update goes over
/// TLS alone, its server proved by the name the block gives it.
#[must_use]
pub fn primary_at(server: &str) -> Option<(String, u16)> {
    host_and_port(server, atomos_dns::TLS_PORT)
}

/// A host and a port after a colon, `default` where there is none.
fn host_and_port(written: &str, default: u16) -> Option<(String, u16)> {
    let (host, port) = match written.rsplit_once(':') {
        Some((host, port)) => (host, port.parse::<u16>().ok().filter(|port| *port > 0)?),
        None => (written, default),
    };
    (!host.is_empty()).then(|| (host.to_ascii_lowercase(), port))
}

/// The instance's domain kept pointing at the machine's public address, by one
/// of two protocols (Q-019, Q-135).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dyndns {
    /// The record kept by `dyndns2`, at this update URL:
    /// `https://…/nic/update`. This or `rfc2136`, the kind as the field's
    /// name (Q-337).
    #[serde(default)]
    pub dyndns2: Option<Spanned<String>>,

    /// The record kept by a DNS UPDATE (RFC 2136) over TLS (RFC 7858) to
    /// this server, the zone's primary: a name or an IPv4 address, which its
    /// certificate proves, and a port where it is not 853 -- never 53, DNS's
    /// port in the clear.
    #[serde(default)]
    pub rfc2136: Option<Spanned<String>>,

    /// How the record is kept: the kind the block writes, `dyndns2` or
    /// `rfc2136`, at its line -- set as the file is read.
    #[serde(skip_deserializing, default = "unkept")]
    pub protocol: Spanned<Protocol>,

    /// Where: what that field says -- set as the file is read.
    #[serde(skip_deserializing, default = "unset")]
    pub server: Spanned<String>,

    /// The account, for `dyndns2`.
    #[serde(default)]
    pub username: Option<Spanned<String>>,

    /// The account's password, for `dyndns2`: a vault reference.
    #[serde(default)]
    pub password: Option<Spanned<VaultRef>>,

    /// The name of the shared key, for `rfc2136`, as the server knows it.
    #[serde(default)]
    pub key_name: Option<Spanned<String>>,

    /// The shared key, for `rfc2136`: a vault reference.
    #[serde(default)]
    pub key: Option<Spanned<VaultRef>>,

    /// Where to ask what the public address is, behind somebody else's NAT:
    /// an HTTPS URL that answers with the address alone.
    #[serde(default)]
    pub address_from: Option<Spanned<String>>,

    /// How often to ask `address_from`: removed, and refused where written
    /// ([`DyndnsEvery`]).
    #[serde(default)]
    pub every: Removed<DyndnsEvery>,

    /// The account the provider knows the machine by: `username` for
    /// `dyndns2`, `key_name` for `rfc2136` -- set as the file is read.
    #[serde(skip_deserializing, default = "unset")]
    pub account: Spanned<String>,

    /// Where its secret is: `password` for `dyndns2`, `key` for `rfc2136`
    /// -- set as the file is read.
    #[serde(skip_deserializing, default = "VaultRef::unread")]
    pub secret: Spanned<VaultRef>,
}

impl Described for Dyndns {
    const BLOCK: &'static Block = {
        let (dyndns2, rfc2136, username, password, key_name, key, address_from, every) =
            match None::<&Self> {
                Some(Self {
                    dyndns2,
                    rfc2136,
                    protocol: _,
                    server: _,
                    username,
                    password,
                    key_name,
                    key,
                    address_from,
                    every,
                    account: _,
                    secret: _,
                }) => (
                    Some(dyndns2),
                    Some(rfc2136),
                    Some(username),
                    Some(password),
                    Some(key_name),
                    Some(key),
                    Some(address_from),
                    Some(every),
                ),
                None => (None, None, None, None, None, None, None, None),
            };
        &Block {
            name: "Dyndns",
            help: "The instance's domain kept pointing at the machine's public address, by one of \
                   two protocols (Q-019, Q-135).",
            closed: true,
            fields: &[
                Field::of(
                    dyndns2,
                    "dyndns2",
                    Kind::Fact,
                    Absence::Nothing("none; one of `dyndns2` and `rfc2136` is written"),
                    "The record kept by `dyndns2`, at this update URL: \
                        `https://\u{2026}/nic/update`. This or `rfc2136`, the kind as the field's \
                        name (Q-337).",
                ),
                Field::of(
                    rfc2136,
                    "rfc2136",
                    Kind::Fact,
                    Absence::Nothing("none; one of `dyndns2` and `rfc2136` is written"),
                    "The record kept by a DNS UPDATE (RFC 2136) over TLS (RFC 7858) to this \
                        server, the zone's primary: its name, which its certificate proves, and a \
                        port where it is not 853.",
                ),
                Field::of(
                    username,
                    "username",
                    Kind::Fact,
                    Absence::Nothing("none; beside `dyndns2`, which needs it, refused without"),
                    "The account, for `dyndns2`.",
                ),
                Field::of(
                    password,
                    "password",
                    Kind::Fact,
                    Absence::Nothing("none; beside `dyndns2`, which needs it, refused without"),
                    "The account's password, for `dyndns2`: a vault reference.",
                ),
                Field::of(
                    key_name,
                    "key_name",
                    Kind::Fact,
                    Absence::Nothing("none; beside `rfc2136`, which needs it, refused without"),
                    "The name of the shared key, for `rfc2136`, as the server knows it.",
                ),
                Field::of(
                    key,
                    "key",
                    Kind::Fact,
                    Absence::Nothing("none; beside `rfc2136`, which needs it, refused without"),
                    "The shared key, for `rfc2136`: a vault reference.",
                ),
                Field::of(
                    address_from,
                    "address_from",
                    Kind::Fact,
                    Absence::Derived("the exposed network's own address"),
                    "Where to ask what the public address is, behind somebody else's NAT: an HTTPS \
                        URL that answers with the address alone.",
                ),
                Field::of(
                    every,
                    "every",
                    Kind::Removed,
                    Absence::Nothing(
                        "none: refused wherever it is written: the domain is asked about every \
                            five minutes, a bound of the standard (Q-518, decision 0100)",
                    ),
                    "How often to ask `address_from`: removed, and refused where written \
                        (`DyndnsEvery`).",
                ),
            ],
        }
    };
}

/// A protocol not yet read: the block's own fields say which, as the file is
/// read, and a block that names none is refused then.
fn unkept() -> Spanned<Protocol> {
    Spanned::new(Protocol::Dyndns2, atomos_text_location::Location::UNKNOWN)
}

/// A text not yet read -- the server, the account -- as [`unkept`] is a
/// protocol.
fn unset() -> Spanned<String> {
    Spanned::new(String::new(), atomos_text_location::Location::UNKNOWN)
}

impl Dyndns {
    /// How the record is kept, and where, from the one of `dyndns2` and
    /// `rfc2136` the block writes (Q-337), and the account and secret that
    /// protocol takes: settled once the file is read, as a type cannot say
    /// "exactly one of two keys".
    ///
    /// # Errors
    ///
    /// [`Error::Contradiction`] where both are written, naming both lines;
    /// [`Error::Invalid`] where neither is, and as [`Dyndns::credentials`].
    pub(crate) fn settle(&mut self, path: &str) -> Result<(), Error> {
        let (protocol, server) = match (&self.dyndns2, &self.rfc2136) {
            (Some(url), None) => (Protocol::Dyndns2, url),
            (None, Some(server)) => (Protocol::Rfc2136, server),
            (Some(url), Some(server)) => {
                return Err(crate::error::Contradiction {
                    path: path.to_owned(),
                    problem: "the record kept two ways".to_owned(),
                    primary: crate::error::Anchor {
                        file: None,
                        location: at(server),
                        field: "dyndns.rfc2136".to_owned(),
                        note: format!("rfc2136: {}", server.value),
                    },
                    related: vec![crate::error::Anchor {
                        file: None,
                        location: at(url),
                        field: "dyndns.dyndns2".to_owned(),
                        note: format!("dyndns2: {}", url.value),
                    }],
                    remedy: "keep the one the provider speaks, and take the other out".to_owned(),
                }
                .at());
            }
            (None, None) => {
                return Err(invalid(
                    path,
                    self.anywhere(),
                    "dyndns",
                    "a block that says nothing of how the record is kept",
                    "dyndns2: <update URL>, or rfc2136: <the zone's primary server>",
                    "neither".to_owned(),
                    "name the protocol the provider speaks as the field, and where it is as its \
                     value",
                ));
            }
        };
        self.protocol = Spanned::new(protocol, server.defined);
        self.server = server.clone();
        let (account, secret) = self.credentials(path)?;
        self.account = account;
        self.secret = secret;
        Ok(())
    }

    /// What the protocol takes, and none of what the other one does: its
    /// account and its secret.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] where one of them is not there, or one of the
    /// other protocol's is.
    fn credentials(&self, path: &str) -> Result<(Spanned<String>, Spanned<VaultRef>), Error> {
        let protocol = self.protocol.value;
        let (takes, other) = match protocol {
            Protocol::Dyndns2 => ("username and password", "key_name and key"),
            Protocol::Rfc2136 => ("key_name and key", "username and password"),
        };
        // What each protocol takes, and the other one's fields here.
        let ((account, account_field), (secret, secret_field), unwanted) = match protocol {
            Protocol::Dyndns2 => (
                (&self.username, "dyndns.username"),
                (&self.password, "dyndns.password"),
                [
                    ("dyndns.key_name", self.key_name.as_ref().map(at)),
                    ("dyndns.key", self.key.as_ref().map(at)),
                ],
            ),
            Protocol::Rfc2136 => (
                (&self.key_name, "dyndns.key_name"),
                (&self.key, "dyndns.key"),
                [
                    ("dyndns.username", self.username.as_ref().map(at)),
                    ("dyndns.password", self.password.as_ref().map(at)),
                ],
            ),
        };
        let missing = |field: &str| {
            invalid(
                path,
                at(&self.protocol),
                field,
                &format!("{} takes it, and it is not there", protocol.word()),
                &format!("{takes}, the secret as vault:<entry>"),
                "nothing".to_owned(),
                "the provider knows the machine by these; write them, the secret as a vault \
                 reference",
            )
        };
        let account = account.as_ref().ok_or_else(|| missing(account_field))?;
        let secret = secret.as_ref().ok_or_else(|| missing(secret_field))?;
        if let Some((field, Some(location))) = unwanted.iter().find(|(_, there)| there.is_some()) {
            return Err(invalid(
                path,
                *location,
                field,
                &format!("{} takes no such field", protocol.word()),
                takes,
                "a value".to_owned(),
                &format!("{other} are the other protocol's: take it out, or write that protocol"),
            ));
        }
        Ok((account.clone(), secret.clone()))
    }
}

impl Dyndns {
    /// The outside service atomos measured speaking TLS 1.2 alone
    /// ([`policy::TLS_1_2_ALONE`]) that `dyndns2`'s update URL names, where
    /// it names one: the one kind of service a project may acknowledge TLS
    /// 1.2 for (D-20261222-2056-2). None for `rfc2136`, whose primary is
    /// asked over TLS 1.3 alone.
    #[must_use]
    pub fn tls_1_2_alone(&self) -> Option<&'static policy::Tls12Service> {
        if self.protocol.value != Protocol::Dyndns2 {
            return None;
        }
        let (host, _, _) = url_at(&self.server.value)?;
        policy::tls_1_2_alone(&host)
    }

    /// [`Dyndns::tls_1_2_alone`], where an acknowledgement of `config` --
    /// whose block this is -- answers the finding it raises,
    /// [`crate::warnings::TLS_1_2_ALONE`], as the hold reads it: the one
    /// host the program speaks TLS 1.2 with, which the build writes in its
    /// settings.
    #[must_use]
    pub fn tls_1_2_with(&self, config: &super::Config) -> Option<&'static policy::Tls12Service> {
        let finding = crate::caveats::tls_1_2_alone(config)?;
        self.tls_1_2_alone()
            .filter(|_| crate::warnings::answered(config, &finding))
    }

    /// A line of the block: the first of its fields written, where the
    /// block says nothing that a line could be pointed at for.
    fn anywhere(&self) -> crate::error::Location {
        [
            self.username.as_ref().map(at),
            self.key_name.as_ref().map(at),
            self.address_from.as_ref().map(at),
            self.password.as_ref().map(at),
            self.key.as_ref().map(at),
        ]
        .into_iter()
        .flatten()
        .min_by_key(|location| location.line)
        .unwrap_or(crate::error::Location { line: 0, column: 0 })
    }
}

/// Check the block on its own terms. Whether the instance has the domain it
/// keeps, and a way to its address, is coherence ([`crate::coherence`]).
///
/// # Errors
///
/// Returns the first [`Error::Invalid`] found.
pub(super) fn validate(path: &str, dyndns: &Dyndns) -> Result<(), Error> {
    where_it_is_kept(path, dyndns)?;
    fields(path, dyndns)?;
    asking(path, dyndns)
}

/// The server, as its protocol reaches it.
fn where_it_is_kept(path: &str, dyndns: &Dyndns) -> Result<(), Error> {
    let protocol = dyndns.protocol.value;
    let server_fine = match protocol {
        Protocol::Dyndns2 => super::https_url(&dyndns.server.value, false),
        Protocol::Rfc2136 => server(&dyndns.server.value),
    };
    if !server_fine {
        let (expected, remedy) = match protocol {
            Protocol::Dyndns2 => (
                "https://, a host, and the path: https://dyndns.example.net/nic/update",
                "HTTPS, because the request carries the password; no user, password or query in \
                 it -- the service writes those itself",
            ),
            Protocol::Rfc2136 => (
                "the zone's primary server, a name or an IPv4 address, and :port where it is not \
                 853, never 53: ns1.example.net, 192.0.2.53:8853",
                "the server the zone's updates go to over DNS over TLS (RFC 7858), as its \
                 certificate names it -- a DNS name, or an IPv4 address in full among its \
                 certificate's address names -- on 853 or the port its TLS listens on, never \
                 53, DNS's port in the clear; where the zone's provider takes no update over \
                 TLS, keep the domain by `dyndns2` over HTTPS where it offers that, or with a \
                 provider that does",
            ),
        };
        return Err(invalid(
            path,
            at(&dyndns.server),
            match protocol {
                Protocol::Dyndns2 => "dyndns.dyndns2",
                Protocol::Rfc2136 => "dyndns.rfc2136",
            },
            "not a server the record can be kept through",
            expected,
            format!("{:?}", dyndns.server.value),
            remedy,
        ));
    }
    Ok(())
}

/// The account's name, the key's name and the secrets.
fn fields(path: &str, dyndns: &Dyndns) -> Result<(), Error> {
    if let Some(username) = &dyndns.username {
        let value = &username.value;
        let fine = !value.is_empty()
            && value.len() <= 255
            && value
                .bytes()
                .all(|byte| byte.is_ascii_graphic() && byte != b':');
        if !fine {
            return Err(invalid(
                path,
                at(username),
                "dyndns.username",
                "not an account name HTTP can send",
                "1 to 255 printable characters, no spaces and no colon",
                format!("{value:?}"),
                "the account the provider gave; a colon would end the name in the request",
            ));
        }
    }
    if let Some(key_name) = &dyndns.key_name
        && !atomos_dns::name::is_ldh_name(key_name.value.trim_end_matches('.'))
    {
        return Err(invalid(
            path,
            at(key_name),
            "dyndns.key_name",
            "not a key name a DNS message can carry",
            "a DNS name, as the server's configuration names the key: office-update.example.net",
            format!("{:?}", key_name.value),
            "the name the key has on the server: letters, digits, hyphens and dots",
        ));
    }
    Ok(())
}

/// Where the address is asked, and how often.
fn asking(path: &str, dyndns: &Dyndns) -> Result<(), Error> {
    if let Some(from) = &dyndns.address_from
        && !super::https_url(&from.value, true)
    {
        return Err(invalid(
            path,
            at(from),
            "dyndns.address_from",
            "not a URL the address can be asked of",
            "https://, a host and a path: https://checkip.example.net",
            format!("{:?}", from.value),
            "HTTPS, so that nobody between can tell the machine another address",
        ));
    }
    Ok(())
}

/// A refusal of one field.
fn invalid(
    path: &str,
    location: crate::error::Location,
    field: &str,
    problem: &str,
    expected: &str,
    found: String,
    remedy: &str,
) -> Error {
    crate::error::Invalid {
        path: path.to_owned(),
        location,
        field: field.to_owned(),
        problem: problem.to_owned(),
        expected: expected.to_owned(),
        found,
        remedy: remedy.to_owned(),
    }
    .at()
}

/// A name or an IPv4 address -- what the server's certificate proves over
/// TLS, as a DNS name or an address name (RFC 5280 section 4.2.1.6) -- and a
/// port where it is not 853, never DNS's port in the clear. A host name's top
/// label is never a number (RFC 3696 section 2,
/// [`atomos_dns::name::is_host_name`]): a host whose top label is all digits
/// is an IPv4 address in full, four decimal octets without a leading zero,
/// or none -- `192.0.2.053` is no name, and no address the check takes.
fn server(written: &str) -> bool {
    let host = match written.rsplit_once(':') {
        Some((host, port))
            if port
                .parse::<u16>()
                .is_ok_and(|port| port > 0 && port != atomos_dns::PORT) =>
        {
            host
        }
        Some(_) => return false,
        None => written,
    };
    match super::networks::parse_octets(host) {
        Some(_) => true,
        None => atomos_dns::name::is_host_name(host),
    }
}
