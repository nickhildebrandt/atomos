// SPDX-License-Identifier: Apache-2.0

//! A person's profiles of the joining kinds -- layer U of the model
//! (research atomos-network-manager, sections 4.6 and 4.8; roadmap M21.31):
//! a wireless network, a wired client on a socket the plan does not
//! declare, and a `WireGuard` client. What a profile is ([`Profile`]), the
//! one reader of its file ([`read`], fuzzed as `read_profile`) and its one
//! writer ([`Profile::json`]), and what the plan leaves to a person
//! ([`admit`], transaction T0). The directory they are kept in is
//! [`store`]'s.
//!
//! **What a profile cannot be.** A bond, a bridge, a VLAN, an address on a
//! network the plan declares, or anything on a link the plan owns: the
//! structure of a machine's networks is declared; a person joins networks.
//!
//! **Its secret.** A person's own profile holds none: its passphrase or
//! key is the person's, kept by their Secret Service and asked for by the
//! desktop's network agent when the network is joined. A profile for
//! everyone is the administrator's, and holds its secret in its own file,
//! which the reconciler alone reads (mode 0600 in its state directory, on
//! the encrypted pool). Never both: a person's secret written here would be
//! readable by whoever administers the machine. In memory a secret is held
//! in the one secret type (decision 0156) from the file's reading to its
//! use, never printed: a profile's `Debug` and every error say none -- a
//! file that is no JSON of a profile's form is said by where it breaks,
//! not by what serde found there, which could be a secret in the wrong
//! place -- and the file's bytes are read and written in a box that is
//! wiped when it goes.

pub mod layer;
pub mod store;

use atomos_cryptography::secret;
use atomos_network_plan::{InterfaceName, Peer, Plan, Prefix};
use atomos_secret::{SecretBox, SecretString};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::supplicant::elements::LONGEST_SSID;
use crate::supplicant::network::Passphrase;
use crate::wifi::security::Proven;
use crate::wifi::station;

/// Where the profiles are kept: the reconciler's state directory, a kept
/// place of decision 0094.
pub const DIRECTORY: &str = "/var/lib/atomos-network-manager/profiles";

/// The longest file a profile is read from, in bytes: far more than the
/// longest profile written.
pub const LONGEST_FILE: u64 = 64 * 1024;

/// The longest name of a profile, in bytes.
pub const LONGEST_NAME: usize = 64;

/// The most profiles the directory holds: past it, a new one is refused,
/// and a listing reads no more.
pub const MOST_PROFILES: usize = 256;

/// The most addresses and allowed prefixes a `WireGuard` client holds.
pub const MOST_PREFIXES: usize = 64;

/// The longest endpoint of a `WireGuard` peer, `<host>:<port>`: a domain
/// name's 253 bytes, a colon and five digits.
pub const LONGEST_ENDPOINT: usize = 259;

/// Why a profile cannot be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The file is longer than any profile.
    #[error("the profile is longer than {LONGEST_FILE} bytes")]
    TooLong,
    /// The bytes are no profile: said by where they break, never by what
    /// was found there.
    #[error(
        "the profile is not one: it is no JSON of a profile's form, from line {line}, column {column}"
    )]
    Malformed {
        /// The line, counted from 1.
        line: usize,
        /// The column, counted from 1.
        column: usize,
    },
    /// A field out of its bounds.
    #[error("the profile's {field} {why}")]
    Unbounded {
        /// The field.
        field: &'static str,
        /// Why it cannot be.
        why: &'static str,
    },
    /// A secret in a person's own profile, which the person's Secret
    /// Service keeps.
    #[error(
        "the profile is a person's own and holds its {field}: a person's secret is kept by their \
         Secret Service, never here"
    )]
    PersonsSecret {
        /// The secret's field.
        field: &'static str,
    },
}

/// Why the plan leaves a profile to nobody (T0).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// The plan declares the wireless network.
    #[error("the plan declares the wireless network {ssid}: it is joined as the plan says")]
    DeclaredNetwork {
        /// Its SSID, as the plan names it.
        ssid: String,
    },
    /// The plan declares the link.
    #[error("the plan declares the link {link}: what is on it is the plan's")]
    DeclaredLink {
        /// The link.
        link: String,
    },
    /// A tunnel's address in a network the plan declares an address of,
    /// or a route to -- one it is on, serves or reaches.
    #[error(
        "the tunnel's address {address} overlaps {declared}, which the plan declares: what is in \
         it is the plan's"
    )]
    DeclaredPrefix {
        /// The tunnel's address.
        address: Prefix,
        /// The plan's network it overlaps.
        declared: Prefix,
    },
}

/// Whose a profile is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Owner {
    /// The person of this uid's alone.
    User(u32),
    /// Everyone's: the administrator's.
    Everyone,
}

/// A person's profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    /// Its name, as the person gave it.
    pub name: String,
    /// Whose it is.
    pub owner: Owner,
    /// Whether it is joined by itself, where its network is in reach.
    pub autoconnect: bool,
    /// What it joins.
    pub kind: Kind,
}

/// What a profile joins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Kind {
    /// A wireless network.
    Wlan(Wlan),
    /// A wired network, on a socket the plan does not declare: a client of
    /// its DHCP.
    Wired(Wired),
    /// A `WireGuard` client.
    Wireguard(Wireguard),
}

/// A wireless network a profile joins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Wlan {
    /// Its SSID, in hexadecimal: an SSID is bytes, not text.
    pub ssid: String,
    /// Whether it hides its SSID: looked for by its name.
    pub hidden: bool,
    /// What joining it proved, or making the profile found: that it asks
    /// a secret -- so that an open or OWE twin never takes it while a
    /// person's secret is locked away -- and that it takes SAE, SAE alone
    /// from then on.
    pub proven: Proven,
    /// The frequencies it was last joined on, in MHz, the latest first:
    /// scanned first when it is joined again. Learnt by joining it, as
    /// [`Wlan::proven`] is, and kept with it across restarts
    /// ([`layer::Layer::learn`]).
    pub frequencies: Vec<u32>,
    /// Its passphrase, in a profile for everyone alone.
    pub passphrase: Option<Passphrase>,
}

/// A wired network a profile joins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Wired {
    /// The card of the socket.
    pub card: InterfaceName,
}

/// A `WireGuard` client a profile is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Wireguard {
    /// The link it makes.
    pub link: InterfaceName,
    /// Its addresses on the tunnel.
    pub addresses: Vec<Prefix>,
    /// The server it reaches.
    pub peer: Peer,
    /// Its private key, as `wg genkey` prints it, in a profile for
    /// everyone alone.
    pub private_key: Option<PrivateKey>,
}

impl Wlan {
    /// The SSID's bytes.
    #[must_use]
    pub fn ssid(&self) -> Vec<u8> {
        unhex(&self.ssid).unwrap_or_default()
    }

    /// The station's profile of it, joined with the profile's passphrase
    /// or, for a person's own, `given` from their Secret Service.
    #[must_use]
    pub fn station(&self, given: Option<Passphrase>) -> station::Profile {
        station::Profile {
            ssid: self.ssid(),
            hidden: self.hidden,
            declared: false,
            proven: self.proven,
            passphrase: self.passphrase.clone().or(given),
            frequencies: self.frequencies.clone(),
        }
    }
}

impl Profile {
    /// The profile as its file holds it: JSON, indented, the fields in
    /// their declared order, in a box wiped when it goes, as it may hold a
    /// secret. The box holds room for the longest file at once, so that it
    /// never grows and leaves a copy behind.
    #[must_use]
    pub fn json(&self) -> SecretBox<Vec<u8>> {
        let mut json = buffer();
        // Every value of a profile is written by serde's derived or string
        // forms, and JSON takes each, into memory; there is no failure to
        // say.
        serde_json::to_writer_pretty(json.expose_secret_mut(), self).unwrap_or_default();
        json.expose_secret_mut().push(b'\n');
        json
    }

    /// The name of its file ([`file_name`]).
    #[must_use]
    pub fn file_name(&self) -> String {
        file_name(self.owner, &self.name)
    }
}

/// The name of the file of the profile `owner` named `name`: the owner and
/// the name in hexadecimal, so that no name a person gives reaches the
/// file system as a path.
#[must_use]
pub fn file_name(owner: Owner, name: &str) -> String {
    let owner = match owner {
        Owner::User(uid) => uid.to_string(),
        Owner::Everyone => "everyone".to_owned(),
    };
    format!("{owner}-{}.json", hex::encode(name))
}

/// How a journal line names the file at `path` in the profiles' directory:
/// a person's profile's file by its owner alone, since its name holds the
/// profile's name in hexadecimal, which reads back to what the person gave
/// it (CONTRIBUTING §12d); the administrator's, the directory itself and
/// anything else in it by its path.
#[must_use]
pub fn file_said(path: &std::path::Path) -> String {
    let owner = path
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .and_then(|name| name.split_once('-'))
        .and_then(|(owner, _)| owner.parse::<u32>().ok());
    match owner {
        Some(uid) => format!("a profile's file of uid {uid}"),
        None => format!("the file {}", path.display()),
    }
}

/// Reads a profile, and refuses one out of its bounds.
///
/// # Errors
///
/// [`Error`] for bytes that are no profile, a field out of its bounds, or a
/// secret in a person's own profile.
pub fn read(input: &[u8]) -> Result<Profile, Error> {
    if u64::try_from(input.len()).map_or(true, |length| length > LONGEST_FILE) {
        return Err(Error::TooLong);
    }
    let profile: Profile = serde_json::from_slice(input).map_err(|error| Error::Malformed {
        line: error.line(),
        column: error.column(),
    })?;
    let unbounded = |field, why| Err(Error::Unbounded { field, why });
    if profile.name.is_empty()
        || profile.name.len() > LONGEST_NAME
        || profile.name.chars().any(char::is_control)
    {
        return unbounded("name", "is 1 to 64 bytes, no control character among them");
    }
    let personal = matches!(profile.owner, Owner::User(_));
    match &profile.kind {
        Kind::Wlan(wlan) => {
            let ssid = unhex(&wlan.ssid).unwrap_or_default();
            if ssid.is_empty() || ssid.len() > LONGEST_SSID {
                return unbounded("ssid", "is 1 to 32 bytes, in lowercase hexadecimal");
            }
            if !is_frequencies(&wlan.frequencies) {
                return unbounded(
                    "frequencies",
                    "are at most 4 frequencies in MHz, each heard on a channel and each once",
                );
            }
            if let Some(passphrase) = &wlan.passphrase {
                if personal {
                    return Err(Error::PersonsSecret {
                        field: "passphrase",
                    });
                }
                if !passphrase.suits_sae() {
                    return unbounded(
                        "passphrase",
                        "is 1 to 128 characters, no control character among them",
                    );
                }
            }
        }
        Kind::Wired(_) => {}
        Kind::Wireguard(wireguard) => {
            if wireguard.addresses.is_empty() || wireguard.addresses.len() > MOST_PREFIXES {
                return unbounded("addresses", "are 1 to 64 prefixes");
            }
            let peer = &wireguard.peer;
            if !is_key(&peer.public) {
                return unbounded(
                    "peer's public key",
                    "is 32 bytes in base64, as wg prints it",
                );
            }
            if peer.allowed.is_empty() || peer.allowed.len() > MOST_PREFIXES {
                return unbounded("peer's allowed prefixes", "are 1 to 64 prefixes");
            }
            if !peer.endpoint.as_deref().is_some_and(is_endpoint) {
                return unbounded("peer's endpoint", "is <host>:<port>, a client's server");
            }
            if let Some(key) = &wireguard.private_key {
                if personal {
                    return Err(Error::PersonsSecret {
                        field: "private key",
                    });
                }
                if !is_key(key.expose_secret()) {
                    return unbounded("private key", "is 32 bytes in base64, as wg prints it");
                }
            }
        }
    }
    Ok(profile)
}

/// Whether the plan leaves `profile` to a person (T0): nothing on a link
/// it declares, no wireless network it declares.
///
/// # Errors
///
/// [`Refusal`] naming what the plan declares.
pub fn admit(profile: &Profile, plan: &Plan) -> Result<(), Refusal> {
    let declared = |link: &InterfaceName| plan.links.iter().any(|known| known.name == *link);
    match &profile.kind {
        Kind::Wlan(wlan) => {
            let ssid = wlan.ssid();
            if let Some(wlan) = plan
                .wlans
                .iter()
                .find(|known| known.ssid.as_bytes() == ssid)
            {
                return Err(Refusal::DeclaredNetwork {
                    ssid: wlan.ssid.clone(),
                });
            }
        }
        Kind::Wired(Wired { card: link }) => {
            if declared(link) {
                return Err(Refusal::DeclaredLink {
                    link: link.word().to_owned(),
                });
            }
        }
        Kind::Wireguard(Wireguard {
            link, addresses, ..
        }) => {
            if declared(link) {
                return Err(Refusal::DeclaredLink {
                    link: link.word().to_owned(),
                });
            }
            // The networks the plan declares: each address's, and each
            // route's destination but the default, which every address is
            // in and a tunnel's routes leave by their own link.
            let networks = plan.addresses.iter().map(|address| address.local).chain(
                plan.routes
                    .iter()
                    .map(|route| route.destination)
                    .filter(|destination| destination.length() > 0),
            );
            for declared in networks {
                if let Some(address) = addresses
                    .iter()
                    .find(|address| overlaps(**address, declared))
                {
                    return Err(Refusal::DeclaredPrefix {
                        address: *address,
                        declared: declared.network(),
                    });
                }
            }
        }
    }
    Ok(())
}

/// Whether the networks of `one` and `other` share an address: the wider
/// holds the narrower's network.
fn overlaps(one: Prefix, other: Prefix) -> bool {
    let (wider, narrower) = if one.length() <= other.length() {
        (one, other)
    } else {
        (other, one)
    };
    wider.contains(narrower.network().address())
}

/// A box for a profile's file, with room for the longest: wiped when it
/// goes.
#[must_use]
pub fn buffer() -> SecretBox<Vec<u8>> {
    SecretBox::init_with_mut(|bytes: &mut Vec<u8>| {
        bytes.reserve_exact(
            usize::try_from(LONGEST_FILE).map_or(usize::MAX, |longest| longest.saturating_add(1)),
        );
    })
}

/// A `WireGuard` private key, held in the one secret type (decision 0156):
/// wiped when it goes, never printed, compared in constant time, and read
/// and written as the text `wg genkey` prints.
#[derive(Clone)]
pub struct PrivateKey(SecretString);

impl PrivateKey {
    /// `text` as a private key: its buffer becomes the secret's, or is
    /// wiped.
    #[must_use]
    pub fn new(text: String) -> Self {
        Self(SecretString::from(text))
    }

    /// The key's text, to be handed on: the one way to it.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        self.0.expose_secret()
    }
}

impl PartialEq for PrivateKey {
    /// The same text, compared in a time that depends on its length alone
    /// (`atomos_cryptography::secret::equal`): the secret type itself has
    /// no comparison, as its crate links no cryptography.
    fn eq(&self, other: &Self) -> bool {
        secret::equal(
            self.expose_secret().as_bytes(),
            other.expose_secret().as_bytes(),
        )
    }
}

impl Eq for PrivateKey {}

impl std::fmt::Debug for PrivateKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("PrivateKey(..)")
    }
}

impl Serialize for PrivateKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.expose_secret())
    }
}

impl<'de> Deserialize<'de> for PrivateKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self::new)
    }
}

/// The bytes lowercase hexadecimal `text` is: `None` for anything else,
/// uppercase digits included -- one spelling of each SSID.
fn unhex(text: &str) -> Option<Vec<u8>> {
    hex::decode(text)
        .ok()
        .filter(|bytes| hex::encode(bytes) == text)
}

/// Whether `frequency`, in MHz, is one a station hears on a channel: above
/// nought -- a station that did not hear one says nought --, within 16 bits.
pub(crate) fn heard_on_a_channel(frequency: u32) -> bool {
    (1..=u32::from(u16::MAX)).contains(&frequency)
}

/// Whether `frequencies` are what a station remembers: at most
/// [`station::REMEMBERED_FREQUENCIES`], each one a channel is heard on --
/// above nought and within the 16 bits a scan reports it in -- and each
/// once.
fn is_frequencies(frequencies: &[u32]) -> bool {
    frequencies.len() <= station::REMEMBERED_FREQUENCIES
        && frequencies
            .iter()
            .all(|frequency| heard_on_a_channel(*frequency))
        && frequencies
            .iter()
            .enumerate()
            .all(|(at, frequency)| !frequencies[..at].contains(frequency))
}

/// Whether `text` is a `WireGuard` key as `wg` prints one: 32 bytes in
/// base64, 43 characters and `=`, the last character carrying four bits
/// and two zeros.
fn is_key(text: &str) -> bool {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const LAST: &[u8] = b"AEIMQUYcgkosw048";
    let bytes = text.as_bytes();
    bytes.len() == 44
        && bytes[43] == b'='
        && bytes[..42].iter().all(|byte| ALPHABET.contains(byte))
        && LAST.contains(&bytes[42])
}

/// Whether `text` is an endpoint, `<host>:<port>`: a host of letters,
/// digits, dots and hyphens, or an IPv6 address in brackets, and a port of
/// 1 to 65535.
fn is_endpoint(text: &str) -> bool {
    let Some((host, port)) = text.rsplit_once(':') else {
        return false;
    };
    let host = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .map_or_else(
            || {
                !host.is_empty()
                    && host
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
            },
            |inner| inner.parse::<std::net::Ipv6Addr>().is_ok(),
        );
    text.len() <= LONGEST_ENDPOINT && host && port.parse::<u16>().is_ok_and(|port| port > 0)
}
