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

use std::fmt;

use atomos_yaml::Spanned;
use serde::Deserialize;

use super::address::Url;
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

/// Its unit.
pub const UNIT: &str = "atomos-dyndns.service";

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

/// The canonical form writes the protocol as the configuration does.
impl serde::Serialize for Protocol {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.word())
    }
}

/// Where an `https://` URL the block writes -- dyndns2's update, and
/// `address_from` -- is reached, read by atomos-uri's one reader of URI
/// references as the block's check reads it: its host, in lower case, its
/// port, 443 where it names none, and the path and query asked for there,
/// `/` where it names none. None for what is no such URL, which the block's
/// check refuses.
#[must_use]
pub fn url_at(url: &str) -> Option<(String, u16, String)> {
    let page = super::address::Page::read(url).filter(|page| page.secure)?;
    Some((page.site.name(), page.site.port, page.target))
}

/// Where the record is kept, as the block writes it: what its protocol's
/// field holds.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub enum Server {
    /// `dyndns2`'s update URL, read as written: shown without what may be
    /// a secret ([`Url`]).
    Update(Url),
    /// `rfc2136`'s zone's primary server, `host[:port]`.
    Primary(String),
}

impl Server {
    /// The text as written, for the program that keeps the record alone:
    /// the URL whole, a token in its query included.
    #[must_use]
    pub fn as_written(&self) -> &str {
        match self {
            Self::Update(url) => url.as_written(),
            Self::Primary(server) => server,
        }
    }

    /// The host the record is kept at, in lower case: none where the field
    /// names no host the check takes.
    #[must_use]
    pub fn host(&self) -> Option<String> {
        match self {
            Self::Update(url) => super::address::Page::of(url.reference()?)
                .filter(|page| page.secure)
                .map(|page| page.site.name()),
            Self::Primary(server) => primary_at(server).map(|(host, _)| host),
        }
    }
}

impl fmt::Display for Server {
    /// As a line names it: the URL as a refusal shows it ([`Url`]), the
    /// primary server as written.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Update(url) => write!(formatter, "{url}"),
            Self::Primary(server) => formatter.write_str(server),
        }
    }
}

/// Where `rfc2136`'s zone's primary server is reached: its host, in lower
/// case, and its port, DNS over TLS's ([`super::dns::TLS_PORT`]) where it
/// names none.
#[must_use]
pub fn primary_at(server: &str) -> Option<(String, u16)> {
    host_and_port(server, super::dns::TLS_PORT)
}

/// A host and a port after a colon, `default` where there is none, read by
/// atomos-uri's one reader of an authority.
fn host_and_port(written: &str, default: u16) -> Option<(String, u16)> {
    let site = super::address::Site::read(written, default)?;
    Some((site.name(), site.port))
}

/// The instance's domain kept pointing at the machine's public address, by one
/// of two protocols (Q-019, Q-135).
#[derive(Debug, Clone, serde::Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dyndns {
    /// The record kept by `dyndns2`, at this update URL:
    /// `https://…/nic/update`. This or `rfc2136`, the kind as the field's
    /// name (Q-337).
    #[serde(default)]
    pub dyndns2: Option<Spanned<Url>>,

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
    pub server: Spanned<Server>,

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
    /// an HTTPS URL that answers with the address alone, read as written
    /// ([`Url`]).
    #[serde(default)]
    pub address_from: Option<Spanned<Url>>,

    /// How often to ask `address_from`: removed, and refused where written
    /// ([`DyndnsEvery`]).
    #[serde(default)]
    pub every: Removed<DyndnsEvery>,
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

/// A server not yet read, as [`unkept`] is a protocol.
fn unset() -> Spanned<Server> {
    Spanned::new(
        Server::Primary(String::new()),
        atomos_text_location::Location::UNKNOWN,
    )
}

impl Dyndns {
    /// How the record is kept, and where, from the one of `dyndns2` and
    /// `rfc2136` the block writes (Q-337): settled once the file is read,
    /// as a type cannot say "exactly one of two keys".
    ///
    /// # Errors
    ///
    /// [`Error::Contradiction`] where both are written, naming both lines;
    /// [`Error::Invalid`] where neither is.
    pub(crate) fn settle(&mut self, path: &str) -> Result<(), Error> {
        let (protocol, server) = match (&self.dyndns2, &self.rfc2136) {
            (Some(url), None) => (Protocol::Dyndns2, url.clone().map(Server::Update)),
            (None, Some(server)) => (Protocol::Rfc2136, server.clone().map(Server::Primary)),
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
        self.server = server;
        Ok(())
    }
}

impl Dyndns {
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
    credentials(path, dyndns)?;
    where_it_is_kept(path, dyndns)?;
    fields(path, dyndns)?;
    asking(path, dyndns)
}

/// What each protocol takes, and none of what the other one does.
fn credentials(path: &str, dyndns: &Dyndns) -> Result<(), Error> {
    let protocol = dyndns.protocol.value;
    let (takes, other) = match protocol {
        Protocol::Dyndns2 => ("username and password", "key_name and key"),
        Protocol::Rfc2136 => ("key_name and key", "username and password"),
    };
    // What each protocol takes, and the other one's fields here.
    let (wanted, unwanted) = match protocol {
        Protocol::Dyndns2 => (
            [
                ("dyndns.username", dyndns.username.is_some()),
                ("dyndns.password", dyndns.password.is_some()),
            ],
            [
                ("dyndns.key_name", dyndns.key_name.as_ref().map(at)),
                ("dyndns.key", dyndns.key.as_ref().map(at)),
            ],
        ),
        Protocol::Rfc2136 => (
            [
                ("dyndns.key_name", dyndns.key_name.is_some()),
                ("dyndns.key", dyndns.key.is_some()),
            ],
            [
                ("dyndns.username", dyndns.username.as_ref().map(at)),
                ("dyndns.password", dyndns.password.as_ref().map(at)),
            ],
        ),
    };
    if let Some((field, _)) = wanted.iter().find(|(_, there)| !there) {
        return Err(invalid(
            path,
            at(&dyndns.protocol),
            field,
            &format!("{} takes it, and it is not there", protocol.word()),
            &format!("{takes}, the secret as vault:<entry>"),
            "nothing".to_owned(),
            "the provider knows the machine by these; write them, the secret as a vault \
             reference",
        ));
    }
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
    Ok(())
}

/// The server, as its protocol reaches it.
fn where_it_is_kept(path: &str, dyndns: &Dyndns) -> Result<(), Error> {
    /// What is wrong with either.
    const PROBLEM: &str = "not a server the record can be kept through";
    match (&dyndns.server.value, &dyndns.dyndns2) {
        (Server::Update(_), Some(url)) if !super::https_url(&url.value, false) => {
            Err(crate::error::Invalid::of_address(
                path,
                "dyndns.dyndns2",
                url,
                (
                    PROBLEM,
                    "https://, a host, and the path: https://dyndns.example.net/nic/update",
                    "HTTPS, because the request carries the password; no user, password or \
                     query in it -- the service writes those itself",
                ),
            )
            .at())
        }
        (Server::Primary(primary), _) if !server(primary) => Err(invalid(
            path,
            at(&dyndns.server),
            "dyndns.rfc2136",
            PROBLEM,
            "the zone's primary server, a name or an IPv4 address, and :port where it is not \
             853, never 53: ns1.example.net, 192.0.2.53:8853",
            format!("{primary:?}"),
            "the server the zone's updates go to over DNS over TLS (RFC 7858), as its \
             certificate names it -- a DNS name, or an IPv4 address in full among its \
             certificate's address names -- on 853 or the port its TLS listens on, never 53, \
             DNS's port in the clear; where the zone's provider takes no update over TLS, keep \
             the domain by `dyndns2` over HTTPS where it offers that, or with a provider that \
             does",
        )),
        _ => Ok(()),
    }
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
        && !super::dns_name(key_name.value.trim_end_matches('.'))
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
    for (field, reference) in [
        ("dyndns.password", &dyndns.password),
        ("dyndns.key", &dyndns.key),
    ] {
        if let Some(reference) = reference {
            super::vault_ref::validate(path, field, reference)?;
        }
    }
    Ok(())
}

/// Where the address is asked, and how often.
fn asking(path: &str, dyndns: &Dyndns) -> Result<(), Error> {
    if let Some(from) = &dyndns.address_from
        && !super::https_url(&from.value, true)
    {
        return Err(crate::error::Invalid::of_address(
            path,
            "dyndns.address_from",
            from,
            (
                "not a URL the address can be asked of",
                "https://, a host and a path: https://checkip.example.net",
                "HTTPS, so that nobody between can tell the machine another address",
            ),
        )
        .at());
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
/// port where it is not 853, never DNS's port in the clear. A name's top
/// label is never all digits (RFC 3696 section 2): a host whose top label is
/// all digits is an IPv4 address in full, four decimal octets without a
/// leading zero, or none -- `192.0.2.053` is no name, and no address the
/// check takes.
fn server(written: &str) -> bool {
    // Read by atomos-uri's one reader of an authority, which reads a host
    // whose top label is a number as an IPv4 address in full or refuses it,
    // and an IPv6 literal as one, which a project does not name (IPv4
    // only, Q-570).
    super::address::Site::read(written, super::dns::TLS_PORT)
        .is_some_and(|site| site.port != super::dns::CLEAR_PORT && site.is_named_or_ipv4())
}
