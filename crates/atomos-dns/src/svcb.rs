// SPDX-License-Identifier: Apache-2.0

//! A service binding's parameters, SVCB's `SvcParams` (RFC 9460 section
//! 2.2): each a key of two bytes, the length of its value in two more, and
//! the value, the keys in strictly increasing order. The one reader and
//! writer of them in the workspace -- an SVCB or HTTPS record's, and DHCP's
//! and IPv6's encrypted resolvers' (RFC 9463), which carry them as SVCB
//! does.
//!
//! The keys RFC 9460 section 14.3.2 registers, and RFC 9461's `dohpath`,
//! are read as what their values say ([`Param`]); any other key is kept as
//! its bytes. A value is held to its key's form: `mandatory` a list of one
//! key or more, strictly increasing, that does not list itself (section
//! 8); `alpn` one protocol identifier or more, each of one to 255 bytes
//! after its length (section 7.1.1); `no-default-alpn` empty; `port` two
//! bytes (section 7.2); `ipv4hint` and `ipv6hint` one address or more
//! (section 7.3); `dohpath` UTF-8 (RFC 9461 section 5); `ech` any bytes,
//! which TLS reads. Parameters that do not agree with each other are
//! refused as section 2.4.3 tells a client to refuse them: a key that
//! `mandatory` lists and the parameters do not hold, and `no-default-alpn`
//! without `alpn`.
//!
//! [`Params`] are kept as they go on the wire, so that what is read writes
//! back as the same bytes, and what is made is held to the rules where it
//! is made and may be refused: a value longer than its two bytes of length
//! say among them. Writing them cannot fail.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::{Error, Fault};

/// The key of the keys a client must understand to use the binding.
pub const MANDATORY: u16 = 0;
/// The key of the protocols the endpoint speaks, by their ALPN identifiers.
pub const ALPN: u16 = 1;
/// The key that says the scheme's default protocols are not spoken.
pub const NO_DEFAULT_ALPN: u16 = 2;
/// The key of the port the endpoint listens on.
pub const PORT: u16 = 3;
/// The key of IPv4 addresses the endpoint may be reached at.
pub const IPV4_HINT: u16 = 4;
/// The key of TLS's Encrypted Client Hello configuration.
pub const ECH: u16 = 5;
/// The key of IPv6 addresses the endpoint may be reached at.
pub const IPV6_HINT: u16 = 6;
/// The key of a DNS over HTTPS server's URI template, relative to its
/// origin (RFC 9461 section 5).
pub const DOH_PATH: u16 = 7;

/// One parameter: its key, and what its value says.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Param {
    /// [`MANDATORY`]: the keys a client must understand, in strictly
    /// increasing order.
    Mandatory(Vec<u16>),
    /// [`ALPN`]: the protocols' identifiers, each the bytes it is.
    Alpn(Vec<Vec<u8>>),
    /// [`NO_DEFAULT_ALPN`]: no value.
    NoDefaultAlpn,
    /// [`PORT`].
    Port(u16),
    /// [`IPV4_HINT`]: the addresses, in their order.
    Ipv4Hint(Vec<Ipv4Addr>),
    /// [`ECH`]: TLS's configuration list, as its bytes.
    Ech(Vec<u8>),
    /// [`IPV6_HINT`]: the addresses, in their order.
    Ipv6Hint(Vec<Ipv6Addr>),
    /// [`DOH_PATH`]: the URI template's text.
    DohPath(String),
    /// Any other key, and its value as its bytes. A key named above, given
    /// so, is read as that key's when [`Params::new`] makes the parameters.
    Other {
        /// Its key.
        key: u16,
        /// Its value.
        value: Vec<u8>,
    },
}

impl Param {
    /// Its key.
    #[must_use]
    pub fn key(&self) -> u16 {
        match self {
            Self::Mandatory(_) => MANDATORY,
            Self::Alpn(_) => ALPN,
            Self::NoDefaultAlpn => NO_DEFAULT_ALPN,
            Self::Port(_) => PORT,
            Self::Ipv4Hint(_) => IPV4_HINT,
            Self::Ech(_) => ECH,
            Self::Ipv6Hint(_) => IPV6_HINT,
            Self::DohPath(_) => DOH_PATH,
            Self::Other { key, .. } => *key,
        }
    }

    /// Its value on the wire, which `at` is where it begins in what is
    /// written: refused where a protocol identifier is longer than its
    /// length byte can say.
    fn value(&self, at: usize) -> Result<Vec<u8>, Error> {
        let mut value = Vec::new();
        match self {
            Self::Mandatory(keys) => {
                for key in keys {
                    value.extend_from_slice(&key.to_be_bytes());
                }
            }
            Self::Alpn(identifiers) => {
                for identifier in identifiers {
                    let length = u8::try_from(identifier.len())
                        .map_err(|_| Error::new(at + value.len(), Fault::AlpnIdTooLong))?;
                    value.push(length);
                    value.extend_from_slice(identifier);
                }
            }
            Self::NoDefaultAlpn => {}
            Self::Port(port) => value.extend_from_slice(&port.to_be_bytes()),
            Self::Ipv4Hint(addresses) => {
                for address in addresses {
                    value.extend_from_slice(&address.octets());
                }
            }
            Self::Ipv6Hint(addresses) => {
                for address in addresses {
                    value.extend_from_slice(&address.octets());
                }
            }
            Self::DohPath(path) => value.extend_from_slice(path.as_bytes()),
            Self::Ech(bytes) | Self::Other { value: bytes, .. } => value.extend_from_slice(bytes),
        }
        Ok(value)
    }
}

/// Service parameters, checked: none -- their default -- or each held to
/// its key's form and all to each other, in their keys' order.
#[derive(Clone, PartialEq, Eq, Hash, Default)]
pub struct Params {
    params: Vec<Param>,
    wire: Vec<u8>,
}

impl Params {
    /// The parameters `params` are, in their keys' order whatever order
    /// they come in: written, and held to the rules [`read`] holds bytes
    /// to.
    ///
    /// # Errors
    ///
    /// [`Error`] at the byte of what is written where it breaks a rule:
    /// [`Fault::ParamTooLong`] for a value longer than 65,535 bytes,
    /// [`Fault::AlpnIdTooLong`] for a protocol identifier longer than 255,
    /// and every fault [`read`] refuses bytes for -- two parameters of one
    /// key ([`Fault::KeysNotIncreasing`]) among them.
    pub fn new(params: impl IntoIterator<Item = Param>) -> Result<Self, Error> {
        let mut params: Vec<Param> = params.into_iter().collect();
        params.sort_by_key(Param::key);
        let mut wire = Vec::new();
        for param in &params {
            let at = wire.len();
            let value = param.value(at + 4)?;
            let length =
                u16::try_from(value.len()).map_err(|_| Error::new(at, Fault::ParamTooLong))?;
            wire.extend_from_slice(&param.key().to_be_bytes());
            wire.extend_from_slice(&length.to_be_bytes());
            wire.extend_from_slice(&value);
        }
        read(&wire)
    }

    /// Whether there are none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.params.is_empty()
    }

    /// Each, in their keys' order.
    pub fn iter(&self) -> std::slice::Iter<'_, Param> {
        self.params.iter()
    }

    /// The one of `key`, if there is one.
    #[must_use]
    pub fn get(&self, key: u16) -> Option<&Param> {
        self.params
            .binary_search_by_key(&key, Param::key)
            .ok()
            .and_then(|index| self.params.get(index))
    }

    /// They on the wire, as section 2.2 writes them.
    #[must_use]
    pub fn wire(&self) -> &[u8] {
        &self.wire
    }
}

/// As their parameters: `Params([Port(853)])`.
impl fmt::Debug for Params {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_tuple("Params").field(&self.params).finish()
    }
}

impl<'a> IntoIterator for &'a Params {
    type Item = &'a Param;
    type IntoIter = std::slice::Iter<'a, Param>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// The service parameters `input` is, all of it: none where it is empty.
/// Where they stand inside something larger -- an SVCB record's data after
/// its target, an encrypted resolver's option after its addresses -- the
/// caller hands the rest of it, and adds where it begins to a refusal's
/// byte.
///
/// # Errors
///
/// [`Error`] at the byte where the input breaks a rule: a parameter that
/// runs past the end ([`Fault::ParamPastEnd`]), a key not above the one
/// before it ([`Fault::KeysNotIncreasing`]), a value not of its key's form
/// ([`Fault::ParamValueLength`], [`Fault::AlpnIdEmpty`],
/// [`Fault::AlpnIdPastValue`], [`Fault::MandatoryListsItself`],
/// [`Fault::MandatoryNotIncreasing`], [`Fault::PathNotUtf8`]), a key
/// `mandatory` lists that no parameter has ([`Fault::MandatoryKeyAbsent`]
/// at it in the list) and `no-default-alpn` without `alpn`
/// ([`Fault::NoDefaultAlpnAlone`] at its key).
pub fn read(input: &[u8]) -> Result<Params, Error> {
    let mut params: Vec<Param> = Vec::new();
    let mut mandatory_at = 0;
    let mut no_default_at = None;
    let mut at = 0;
    while at < input.len() {
        let header = input
            .get(at..at + 4)
            .ok_or(Error::new(at, Fault::ParamPastEnd))?;
        let key = u16::from_be_bytes([header[0], header[1]]);
        let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
        if params.last().is_some_and(|last| last.key() >= key) {
            return Err(Error::new(at, Fault::KeysNotIncreasing));
        }
        let start = at + 4;
        let value = input
            .get(start..start + length)
            .ok_or(Error::new(start, Fault::ParamPastEnd))?;
        match key {
            MANDATORY => mandatory_at = start,
            NO_DEFAULT_ALPN => no_default_at = Some(at),
            _ => {}
        }
        params.push(param(key, value, start)?);
        at = start + length;
    }
    let holds = |key: u16| params.binary_search_by_key(&key, Param::key).is_ok();
    if let Some(Param::Mandatory(keys)) = params.first()
        && let Some(index) = keys.iter().position(|key| !holds(*key))
    {
        return Err(Error::new(
            mandatory_at + 2 * index,
            Fault::MandatoryKeyAbsent,
        ));
    }
    if let Some(at) = no_default_at
        && !holds(ALPN)
    {
        return Err(Error::new(at, Fault::NoDefaultAlpnAlone));
    }
    Ok(Params {
        params,
        wire: input.to_vec(),
    })
}

/// The parameter of `key` whose value is `value`, which begins at `start`.
fn param(key: u16, value: &[u8], start: usize) -> Result<Param, Error> {
    let length = Error::new(start, Fault::ParamValueLength);
    Ok(match key {
        MANDATORY => Param::Mandatory(mandatory(value, start)?),
        ALPN => Param::Alpn(alpn(value, start)?),
        NO_DEFAULT_ALPN if value.is_empty() => Param::NoDefaultAlpn,
        NO_DEFAULT_ALPN => return Err(length),
        PORT => Param::Port(u16::from_be_bytes(
            <[u8; 2]>::try_from(value).map_err(|_| length)?,
        )),
        IPV4_HINT => Param::Ipv4Hint(
            whole::<4>(value)
                .ok_or(length)?
                .iter()
                .map(|octets| Ipv4Addr::from(*octets))
                .collect(),
        ),
        ECH => Param::Ech(value.to_vec()),
        IPV6_HINT => Param::Ipv6Hint(
            whole::<16>(value)
                .ok_or(length)?
                .iter()
                .map(|octets| Ipv6Addr::from(*octets))
                .collect(),
        ),
        DOH_PATH => Param::DohPath(String::from_utf8(value.to_vec()).map_err(|error| {
            Error::new(start + error.utf8_error().valid_up_to(), Fault::PathNotUtf8)
        })?),
        _ => Param::Other {
            key,
            value: value.to_vec(),
        },
    })
}

/// `value` as one piece or more of `N` bytes, none left over; none where it
/// is empty or ends within a piece.
fn whole<const N: usize>(value: &[u8]) -> Option<&[[u8; N]]> {
    match value.as_chunks::<N>() {
        (pieces, []) if !pieces.is_empty() => Some(pieces),
        _ => None,
    }
}

/// The keys of a `mandatory` value, which begins at `start`.
fn mandatory(value: &[u8], start: usize) -> Result<Vec<u16>, Error> {
    let pairs = whole::<2>(value).ok_or(Error::new(start, Fault::ParamValueLength))?;
    let mut keys: Vec<u16> = Vec::with_capacity(pairs.len());
    for (index, pair) in pairs.iter().enumerate() {
        let key = u16::from_be_bytes(*pair);
        let at = start + 2 * index;
        if key == MANDATORY {
            return Err(Error::new(at, Fault::MandatoryListsItself));
        }
        if keys.last().is_some_and(|last| *last >= key) {
            return Err(Error::new(at, Fault::MandatoryNotIncreasing));
        }
        keys.push(key);
    }
    Ok(keys)
}

/// The protocol identifiers of an `alpn` value, which begins at `start`.
fn alpn(value: &[u8], start: usize) -> Result<Vec<Vec<u8>>, Error> {
    if value.is_empty() {
        return Err(Error::new(start, Fault::ParamValueLength));
    }
    let mut identifiers = Vec::new();
    let mut at = 0;
    while let Some(&length) = value.get(at) {
        if length == 0 {
            return Err(Error::new(start + at, Fault::AlpnIdEmpty));
        }
        let identifier = value
            .get(at + 1..at + 1 + usize::from(length))
            .ok_or(Error::new(start + at, Fault::AlpnIdPastValue))?;
        identifiers.push(identifier.to_vec());
        at += 1 + identifier.len();
    }
    Ok(identifiers)
}
