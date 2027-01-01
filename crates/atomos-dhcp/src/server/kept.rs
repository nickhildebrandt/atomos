// SPDX-License-Identifier: Apache-2.0

//! What a server keeps of a network's leases (decision 0292), a record at
//! a time: a lease -- granted, renewed, released or ended -- or an address
//! held, found held on the wire or declined by its client. The kept place
//! holds the records in the order they were made; what the server knows of
//! an address is its last lease and the last hold made after it
//! ([`fold`]).
//!
//! A record is written before the acknowledgement it makes leaves (RFC
//! 2131, section 3.1, step 4), so what the server keeps is never less than
//! what it told a client. Its times are the wall clock's, seconds since
//! 1970, as the Network Manager's model states a served lease's end: the
//! boot clock begins again at every boot, and a lease outlives one.
//!
//! The form, every number big-endian, each record one payload of the kept
//! place's framing:
//!
//! | Bytes | Lease (`1`) | Held (`2`) | Declined (`3`) |
//! | --- | --- | --- | --- |
//! | 1 | kind | kind | kind |
//! | 4 | the address | the address | the address |
//! | 8 | when it ends | when it is no longer held | when it is no longer held |
//! | 6 | the client's card | the card that holds it | the card that declined it |
//! | 1 + n | the client's key, 1 to 255 bytes | -- | -- |
//! | 1 + n | its host name, 0 to [`HOST_NAME`] bytes | -- | -- |
//!
//! The reader is strict: a kind it does not know, a field cut short, a key
//! or a host name out of its bounds or of a byte a host name does not have,
//! or a byte after the record refuses it. It is fuzzed
//! (`read_dhcp4_kept_lease`): the kept place is the server's own, but a disk
//! that lost a write, or anyone who reached the place, hands it what they
//! hand it.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use crate::message::HardwareAddress;
use crate::server::ClientKey;

/// The longest host name kept: a name's longest text (RFC 1035, section
/// 2.3.4, 253 bytes written as text).
pub const HOST_NAME: usize = 253;

/// What the server keeps of an address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Record {
    /// A lease: granted or renewed until `expires`, or ended -- released,
    /// or given up for another address of the same client -- at it.
    Lease {
        /// The address.
        address: Ipv4Addr,
        /// The client it is leased to.
        client: ClientKey,
        /// The client's card.
        hardware: HardwareAddress,
        /// The host name the client asked to be known by, as kept.
        host_name: Option<HostName>,
        /// When it ends, in seconds since 1970.
        expires: u64,
    },
    /// An address held by a card that holds it on the wire: one that
    /// answered for it when the server probed it, or the client a kept
    /// lease took it back from. It is that card's to ask for.
    Held {
        /// The address.
        address: Ipv4Addr,
        /// The card that holds it.
        by: HardwareAddress,
        /// When it is no longer held, in seconds since 1970.
        expires: u64,
    },
    /// An address declined by the client it was leased or offered to (RFC
    /// 2131, section 4.3.3), which found it held by another: nobody's to
    /// ask for while it is held.
    Declined {
        /// The address.
        address: Ipv4Addr,
        /// The card that declined it.
        by: HardwareAddress,
        /// When it is no longer held, in seconds since 1970.
        expires: u64,
    },
}

impl Record {
    /// The address it is of.
    #[must_use]
    pub fn address(&self) -> Ipv4Addr {
        match self {
            Self::Lease { address, .. }
            | Self::Held { address, .. }
            | Self::Declined { address, .. } => *address,
        }
    }

    /// When it ends, in seconds since 1970.
    #[must_use]
    pub fn expires(&self) -> u64 {
        match self {
            Self::Lease { expires, .. }
            | Self::Held { expires, .. }
            | Self::Declined { expires, .. } => *expires,
        }
    }

    /// The record in its form.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(32);
        match self {
            Self::Lease {
                address,
                client,
                hardware,
                host_name,
                expires,
            } => {
                bytes.push(LEASE);
                bytes.extend_from_slice(&address.octets());
                bytes.extend_from_slice(&expires.to_be_bytes());
                bytes.extend_from_slice(&hardware.0);
                let key = client.bytes();
                // A key is 255 bytes at most, which `ClientKey` holds.
                bytes.push(u8::try_from(key.len()).unwrap_or(u8::MAX));
                bytes.extend_from_slice(key);
                let name = host_name.as_ref().map_or(&[][..], |name| name.0.as_bytes());
                // A host name is HOST_NAME bytes at most, which `HostName`
                // holds.
                bytes.push(u8::try_from(name.len()).unwrap_or(u8::MAX));
                bytes.extend_from_slice(name);
            }
            Self::Held {
                address,
                by,
                expires,
            }
            | Self::Declined {
                address,
                by,
                expires,
            } => {
                bytes.push(if matches!(self, Self::Held { .. }) {
                    HELD
                } else {
                    DECLINED
                });
                bytes.extend_from_slice(&address.octets());
                bytes.extend_from_slice(&expires.to_be_bytes());
                bytes.extend_from_slice(&by.0);
            }
        }
        bytes
    }

    /// Whether it is a hold: held or declined.
    fn is_hold(&self) -> bool {
        !matches!(self, Self::Lease { .. })
    }
}

/// A lease's kind byte.
const LEASE: u8 = 1;

/// A held address's.
const HELD: u8 = 2;

/// A declined address's.
const DECLINED: u8 = 3;

/// A host name a client asked to be known by (option 12), as the server
/// keeps it: its letters, digits, dots and hyphens alone, the rest taken
/// away as Kea took them before (`hostname-char-set`), one to [`HOST_NAME`]
/// bytes. Whether a lease is named by it is the lease names' policy
/// (decision 0076), never the server's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostName(String);

impl HostName {
    /// What is kept of the name `asked`: none where nothing is left or more
    /// than [`HOST_NAME`] bytes are.
    #[must_use]
    pub fn of(asked: &[u8]) -> Option<Self> {
        let kept: String = asked
            .iter()
            .filter(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
            .map(|byte| char::from(*byte))
            .collect();
        (!kept.is_empty() && kept.len() <= HOST_NAME).then_some(Self(kept))
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

atomos_error::error! {
    /// Why bytes are no record.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// A kind the form does not have.
        #[error(
            "a record of kind {0}, which is none of a lease (1), an address held (2) and one declined (3)"
        )]
        Kind(u8),
        /// Cut short.
        #[error("a record cut short")]
        Short,
        /// A client's key that is empty.
        #[error("a lease whose client's key is empty")]
        Key,
        /// A host name longer than [`HOST_NAME`], or of a byte none has.
        #[error("a lease whose host name is longer than 253 bytes or holds a byte no host name has")]
        HostName,
        /// Bytes after the record.
        #[error("{0} bytes after the record")]
        Trailing(usize),
    }
}

/// The record `input` holds.
///
/// # Errors
///
/// [`Error`]: where it is none.
pub fn read(input: &[u8]) -> Result<Record, Error> {
    let mut rest = input;
    let kind = take::<1>(&mut rest)?[0];
    let address = Ipv4Addr::from(take::<4>(&mut rest)?);
    let expires = u64::from_be_bytes(take::<8>(&mut rest)?);
    let hardware = HardwareAddress(take::<6>(&mut rest)?);
    let record = match kind {
        LEASE => {
            let key = counted(&mut rest)?;
            let client = ClientKey::of(key).ok_or(Error::Key)?;
            let name = counted(&mut rest)?;
            let host_name = if name.is_empty() {
                None
            } else {
                Some(
                    HostName::of(name)
                        .filter(|kept| kept.0.len() == name.len())
                        .ok_or(Error::HostName)?,
                )
            };
            Record::Lease {
                address,
                client,
                hardware,
                host_name,
                expires,
            }
        }
        HELD => Record::Held {
            address,
            by: hardware,
            expires,
        },
        DECLINED => Record::Declined {
            address,
            by: hardware,
            expires,
        },
        other => return Err(Error::Kind(other)),
    };
    if !rest.is_empty() {
        return Err(Error::Trailing(rest.len()));
    }
    Ok(record)
}

/// The next `N` bytes of `rest`, taken.
fn take<const N: usize>(rest: &mut &[u8]) -> Result<[u8; N], Error> {
    let (taken, after) = rest.split_first_chunk::<N>().ok_or(Error::Short)?;
    *rest = after;
    Ok(*taken)
}

/// The bytes after a count of one byte, taken.
fn counted<'a>(rest: &mut &'a [u8]) -> Result<&'a [u8], Error> {
    let [length] = take::<1>(rest)?;
    let (taken, after) = rest
        .split_at_checked(usize::from(length))
        .ok_or(Error::Short)?;
    *rest = after;
    Ok(taken)
}

/// What the records `records`, in the order they were made, say of each
/// address: its last lease, and the last hold made after it -- a lease
/// made after a hold ends it, and a hold made after a lease leaves the
/// lease as its last record has it. In the addresses' order, an address's
/// lease before its hold.
#[must_use]
pub fn fold(records: impl IntoIterator<Item = Record>) -> Vec<Record> {
    let mut known: BTreeMap<Ipv4Addr, [Option<Record>; 2]> = BTreeMap::new();
    for record in records {
        let [lease, hold] = known.entry(record.address()).or_default();
        if record.is_hold() {
            *hold = Some(record);
        } else {
            *hold = None;
            *lease = Some(record);
        }
    }
    known.into_values().flatten().flatten().collect()
}
