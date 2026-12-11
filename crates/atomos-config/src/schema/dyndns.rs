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
//!   every: 5min                  # only behind NAT; default 5min
//! ```
//!
//! The name kept is the instance's `domain`, which is no field here. The
//! address is the exposed network's own, noticed as it changes -- or, behind
//! somebody else's NAT, whatever `address_from` answers, asked `every` so
//! often.

use serde::Deserialize;
use serde_saphyr::Spanned;

use super::units::Duration;
use super::{VaultRef, at};
use crate::error::Error;

/// How often `address_from` is asked where nobody says: every five minutes.
pub const EVERY: u32 = 300;

/// Where the program is on the target: shipped beside `atomos` as the keyring
/// is, and put into the image by the build (decision 0038).
pub const PROGRAM: &str = "/usr/lib/atomos/atomos-dyndns";

/// Where the build writes what the program is told: names, never a secret.
pub const SETTINGS: &str = "/etc/atomos/dyndns";

/// Its unit.
pub const UNIT: &str = "atomos-dyndns.service";

/// The credential the keyring gives the unit: the password, or the key.
pub const CREDENTIAL: &str = "secret";

/// The most seldom it may be asked: once a day, past which the record is a
/// day out of date before anybody notices.
const SELDOMEST: u32 = 86_400;

/// The most often: once a minute, past which the service asked is being
/// pestered.
const OFTENEST: u32 = 60;

/// How the record is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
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
/// case, and its port, 53 where it names none.
#[must_use]
pub fn primary_at(server: &str) -> Option<(String, u16)> {
    host_and_port(server, 53)
}

/// A host and a port after a colon, `default` where there is none.
fn host_and_port(written: &str, default: u16) -> Option<(String, u16)> {
    let (host, port) = match written.rsplit_once(':') {
        Some((host, port)) => (host, port.parse::<u16>().ok().filter(|port| *port > 0)?),
        None => (written, default),
    };
    (!host.is_empty()).then(|| (host.to_ascii_lowercase(), port))
}

/// The block.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dyndns {
    /// The record kept by `dyndns2`, at this update URL:
    /// `https://…/nic/update`. This or `rfc2136`, the kind as the field's
    /// name (Q-337).
    #[serde(default)]
    pub dyndns2: Option<Spanned<String>>,

    /// The record kept by a DNS UPDATE (RFC 2136) to this server, the zone's
    /// primary: a name or an address, and a port where it is not 53.
    #[serde(default)]
    pub rfc2136: Option<Spanned<String>>,

    /// The former spelling's switch (Q-337), read with `server` as the
    /// field it names: `protocol: dyndns2` and `server: <url>` are
    /// `dyndns2: <url>`.
    #[serde(default, rename = "protocol")]
    pub former_protocol: Option<Spanned<Protocol>>,

    /// The former spelling's server, read with `protocol` (Q-337).
    #[serde(default, rename = "server")]
    pub former_server: Option<Spanned<String>>,

    /// How the record is kept: the kind the block writes, `dyndns2` or
    /// `rfc2136`, at its line -- set as the file is read.
    #[serde(skip_deserializing, default = "unkept")]
    pub protocol: Spanned<Protocol>,

    /// Where: what that field says -- set as the file is read.
    #[serde(skip_deserializing, default = "super::former::unwritten")]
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

    /// How often to ask `address_from`: `5min`, `1h`.
    #[serde(default)]
    pub every: Option<Spanned<Duration>>,
}

/// A protocol not yet read: the block's own fields say which, as the file is
/// read, and a block that names none is refused then.
fn unkept() -> Spanned<Protocol> {
    Spanned::new(
        Protocol::Dyndns2,
        serde_saphyr::Location::UNKNOWN,
        serde_saphyr::Location::UNKNOWN,
    )
}

/// The former spelling's pair, `protocol` and `server`, as one value.
struct Former {
    /// `dyndns2` or `rfc2136`.
    protocol: Protocol,
    /// What `server` said.
    server: String,
}

impl super::former::Said for Former {
    fn said(&self) -> String {
        format!("{}, server: {}", self.protocol.word(), self.server)
    }
}

impl super::former::Spelled for Dyndns {
    /// `protocol` and `server` read as the field the protocol names
    /// (Q-337), and how the record is kept taken from the one field the
    /// block writes.
    fn read_former_spellings(
        &mut self,
        path: &str,
        translated: &mut Vec<super::former::Translated>,
    ) -> Result<(), Error> {
        match (self.former_protocol.take(), self.former_server.take()) {
            (Some(protocol), Some(server)) => {
                let former = Spanned::new(
                    Former {
                        protocol: protocol.value,
                        server: server.value,
                    },
                    protocol.referenced,
                    protocol.defined,
                );
                let successor = match protocol.value {
                    Protocol::Dyndns2 => ("dyndns.dyndns2", &mut self.dyndns2),
                    Protocol::Rfc2136 => ("dyndns.rfc2136", &mut self.rfc2136),
                };
                super::former::read_as_successor(
                    path,
                    ("dyndns.protocol", Some(former)),
                    successor,
                    |former| former.server.clone(),
                    translated,
                )?;
            }
            (Some(alone), None) => {
                return Err(half_former(path, at(&alone), "dyndns.protocol", "server"));
            }
            (None, Some(alone)) => {
                return Err(half_former(path, at(&alone), "dyndns.server", "protocol"));
            }
            (None, None) => {}
        }
        let (protocol, server) = match (&self.dyndns2, &self.rfc2136) {
            (Some(url), None) => (Protocol::Dyndns2, url),
            (None, Some(server)) => (Protocol::Rfc2136, server),
            (Some(url), Some(server)) => {
                return Err(crate::error::Contradiction {
                    path: path.to_owned(),
                    problem: "the record kept two ways".to_owned(),
                    primary: crate::error::Anchor {
                        location: at(server),
                        field: "dyndns.rfc2136".to_owned(),
                        note: format!("rfc2136: {}", server.value),
                    },
                    related: vec![crate::error::Anchor {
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
        self.protocol = Spanned::new(protocol, server.referenced, server.defined);
        self.server = server.clone();
        Ok(())
    }
}

/// Half of the former spelling: `protocol` without `server`, or the other
/// way round.
fn half_former(path: &str, location: crate::error::Location, field: &str, missing: &str) -> Error {
    invalid(
        path,
        location,
        field,
        &format!("a former spelling without its `{missing}`"),
        "dyndns2: <update URL>, or rfc2136: <the zone's primary server>",
        "half of the pair".to_owned(),
        "write the kind as the field's name and where it is as its value (Q-337)",
    )
}

impl Dyndns {
    /// A line of the block: the first of its fields written, where the
    /// block says nothing that a line could be pointed at for.
    fn anywhere(&self) -> crate::error::Location {
        [
            self.username.as_ref().map(at),
            self.key_name.as_ref().map(at),
            self.address_from.as_ref().map(at),
            self.every.as_ref().map(at),
            self.password.as_ref().map(at),
            self.key.as_ref().map(at),
        ]
        .into_iter()
        .flatten()
        .min_by_key(|location| location.line)
        .unwrap_or(crate::error::Location { line: 0, column: 0 })
    }

    /// How often `address_from` is asked, in seconds.
    #[must_use]
    pub fn every_seconds(&self) -> u32 {
        self.every
            .as_ref()
            .and_then(|every| u32::try_from(every.value.seconds()).ok())
            .unwrap_or(EVERY)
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
    let protocol = dyndns.protocol.value;
    let server_fine = match protocol {
        Protocol::Dyndns2 => https(&dyndns.server.value, false),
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
                 53: ns1.example.net, 192.0.2.53:5353",
                "the server the zone's updates go to, as nsupdate's `server` names it",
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
        && !https(&from.value, true)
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
    if let Some(every) = &dyndns.every {
        if dyndns.address_from.is_none() {
            return Err(invalid(
                path,
                at(every),
                "dyndns.every",
                "how often to ask, with nothing to ask",
                "every together with address_from",
                format!("{:?}", every.value.to_string()),
                "without address_from the address is the exposed network's own, noticed the \
                 moment it changes; take every out, or say where to ask",
            ));
        }
        if !u32::try_from(every.value.seconds())
            .is_ok_and(|seconds| (OFTENEST..=SELDOMEST).contains(&seconds))
        {
            return Err(invalid(
                path,
                at(every),
                "dyndns.every",
                "not a period the address can be asked at",
                "1min to 1d: 5min, 30min, 1h",
                format!("{:?}", every.value.to_string()),
                "between once a minute and once a day",
            ));
        }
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

/// An HTTPS URL with a host and nothing in it the service writes itself: no
/// user, no password and -- for an update URL -- no query.
fn https(url: &str, query: bool) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let host = rest.split(['/', '?']).next().unwrap_or_default();
    let host = host.rsplit_once(':').map_or(host, |(host, port)| {
        if port.parse::<u16>().is_ok_and(|port| port > 0) {
            host
        } else {
            ""
        }
    });
    !url.chars().any(|c| c.is_whitespace() || c.is_control())
        && !rest.contains('@')
        && (query || !rest.contains('?'))
        && (super::dns_name(host) || super::networks::parse_octets(host).is_some())
}

/// A name or an IPv4 address, and a port where it is not 53.
fn server(written: &str) -> bool {
    let host = match written.rsplit_once(':') {
        Some((host, port)) if port.parse::<u16>().is_ok_and(|port| port > 0) => host,
        Some(_) => return false,
        None => written,
    };
    super::dns_name(host) || super::networks::parse_octets(host).is_some()
}
