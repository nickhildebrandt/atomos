// SPDX-License-Identifier: Apache-2.0

//! A table's named sets (`linux/netfilter/nf_tables.h`, `NFTA_SET_*` and
//! `NFTA_SET_ELEM_*`): what a set is declared as -- its key, its flags, its
//! timeout -- and its elements as the kernel holds them, written by
//! [`super::batch`] and read back from a dump.
//!
//! **A key is a sequence of fields** ([`Field`]): an IPv4 or IPv6 address,
//! a hardware address, a port. One field is its own length; a key of
//! several (nft's concatenation, `ipv4_addr . inet_service`) gives each
//! field a whole number of the kernel's 32-bit registers, its value first
//! and nought after it, as `nft_set_desc_concat` and nft's `concat` write
//! them. The kernel stores the key's type for its readers and never
//! interprets it: nft's numbers (`TYPE_IPADDR` and the like, six bits a
//! field, the first field highest) are written, so that `nft list` names
//! each field as atomos declared it.
//!
//! **An interval set holds ranges** as the kernel's interval sets do: a
//! range's first value as an element, and the value after its last as an
//! element marked `NFT_SET_ELEM_INTERVAL_END` -- none where the range ends
//! at the key's greatest value, which has no value after it. Ranges that
//! overlap or touch are one range before they are written
//! ([`intervals`]), since a value both the end of one and the start of the
//! next would be two elements of one key; and a set read back is read as
//! the ranges its elements cover ([`ranges`]), whatever form wrote it.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use super::{GET_SET, GET_SET_ELEMENT, HEADER, NEW_SET, NEW_SET_ELEMENT, TableName, VERSION};
use crate::attributes::{self, Malformed, Writer};
use crate::{Buffer, Payload, Readable};

/// `NFTA_SET_TABLE`, `_NAME`, `_FLAGS`, `_KEY_TYPE`, `_KEY_LEN`, `_DESC`,
/// `_ID` and `_TIMEOUT`.
pub(crate) const SET_TABLE: u16 = 1;
/// `NFTA_SET_NAME`: the set's name, which the batch's set and element
/// messages name it by.
pub(crate) const SET_NAME: u16 = 2;
const SET_FLAGS: u16 = 3;
const SET_KEY_TYPE: u16 = 4;
const SET_KEY_LENGTH: u16 = 5;
const SET_DESCRIPTION: u16 = 9;
const SET_ID: u16 = 10;
const SET_TIMEOUT: u16 = 11;
const SET_GC_INTERVAL: u16 = 12;
const SET_DATA_TYPE: u16 = 6;
const SET_DATA_LENGTH: u16 = 7;
/// `NFTA_SET_USERDATA`: what the kernel keeps for nft and hands back in
/// every dump -- here the byte order of a key of one field and of a map's
/// data ([`byte_orders`]).
const SET_USERDATA: u16 = 13;

/// libnftnl's `NFTNL_UDATA_SET_KEYBYTEORDER` and `_DATABYTEORDER`, the
/// kinds of the user data's type-length-values, and nft's `enum byteorder`'s
/// `BYTEORDER_HOST_ENDIAN` and `BYTEORDER_BIG_ENDIAN` (nftables 1.1.3,
/// `include/expression.h`).
const KEY_BYTE_ORDER: u8 = 0;
const DATA_BYTE_ORDER: u8 = 1;
const HOST_ORDER: u32 = 1;
const NETWORK_ORDER: u32 = 2;

/// `NFTA_SET_DESC_SIZE` and `NFTA_SET_DESC_CONCAT`; `NFTA_LIST_ELEM` and
/// `NFTA_SET_FIELD_LEN` within the latter.
const DESCRIPTION_SIZE: u16 = 1;
const DESCRIPTION_CONCATENATION: u16 = 2;
const LIST_ELEMENT: u16 = 1;
const FIELD_LENGTH: u16 = 1;

/// `NFT_SET_ANONYMOUS`, `_CONSTANT`, `_INTERVAL`, `_TIMEOUT`, `_EVAL` and
/// `_CONCAT`.
const ANONYMOUS: u32 = 0x1;
const CONSTANT: u32 = 0x2;
const INTERVAL: u32 = 0x4;
const TIMEOUT: u32 = 0x10;
const EVALUATED: u32 = 0x20;
const CONCATENATED: u32 = 0x80;

/// The bits of a set atomos writes: any other -- a map's
/// (`NFT_SET_MAP`), an object map's (`NFT_SET_OBJECT`), expressions on its
/// elements (`NFT_SET_EXPR`) -- makes the set one atomos does not write.
const WRITTEN: u32 = CONSTANT | INTERVAL | TIMEOUT | EVALUATED | CONCATENATED;

/// `NFTA_SET_ELEM_LIST_SET_ID`: the number of the set a list of elements
/// belongs to within its transaction, by which a set of a rule's own is
/// named before the kernel names it.
pub(crate) const LIST_SET_ID: u16 = 4;

/// `NFT_SET_ANONYMOUS` and `NFT_SET_MAP`, of a set of a rule's own.
pub(crate) const ANONYMOUS_SET: u32 = ANONYMOUS;
const MAP: u32 = 0x8;

/// `NFTA_SET_ELEM_LIST_TABLE`, `_SET` and `_ELEMENTS`.
pub(crate) const LIST_TABLE: u16 = 1;
/// `NFTA_SET_ELEM_LIST_SET`: the set a list of elements belongs to, which
/// the batch's element messages name.
pub(crate) const LIST_SET: u16 = 2;
/// `NFTA_SET_ELEM_LIST_ELEMENTS`: the nest of a list's elements, which the
/// batch writes a list of elements in.
pub(crate) const LIST_ELEMENTS: u16 = 3;

/// `NFTA_SET_ELEM_KEY`, `_DATA`, `_FLAGS`, `_TIMEOUT` and `_EXPIRATION`;
/// `NFTA_DATA_VALUE` within the key and the data.
const ELEMENT_KEY: u16 = 1;
const ELEMENT_DATA: u16 = 2;
const ELEMENT_FLAGS: u16 = 3;
const ELEMENT_TIMEOUT: u16 = 4;
const ELEMENT_EXPIRATION: u16 = 5;
const DATA_VALUE: u16 = 1;

/// `NFT_SET_ELEM_INTERVAL_END`.
const INTERVAL_END: u32 = 0x1;

/// The longest name a set has, its NUL not counted (`NFT_SET_MAXNAMELEN`
/// less one).
pub const LONGEST_NAME: usize = 255;

/// The longest key: the kernel's sixteen 32-bit registers
/// (`NFT_REG32_COUNT`, `NFT_DATA_VALUE_MAXLEN`).
const LONGEST_KEY: usize = 64;

/// The most fields a key has: as many as nft's 32-bit number of its type
/// names whole, six bits each.
const MOST_FIELDS: usize = 5;

/// The bits nft gives one field of a concatenation's type (`TYPE_BITS`).
const TYPE_BITS: u32 = 6;

/// A field of a set's key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Field {
    /// An IPv4 address, nft's `ipv4_addr`.
    Ipv4,
    /// An IPv6 address, nft's `ipv6_addr`.
    Ipv6,
    /// A hardware address, nft's `ether_addr`.
    Ether,
    /// A transport protocol's port, nft's `inet_service`.
    Port,
    /// An interface's name, nft's `ifname`: sixteen bytes, padded with
    /// nought.
    Interface,
    /// A transport protocol's number, nft's `inet_proto`.
    Protocol,
    /// A connection's state's bit, nft's `ct_state`, in the host's order.
    State,
    /// An address's type as the routing table says it (`RTN_*`), nft's
    /// `fib_addrtype`, in the host's order.
    AddressType,
    /// An `ICMPv6` message's type, nft's `icmpv6_type`.
    Icmpv6Type,
    /// A packet's mark, nft's `mark`, in the host's order.
    Mark,
}

impl Field {
    /// Its word in nft's language.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Ipv4 => "ipv4_addr",
            Self::Ipv6 => "ipv6_addr",
            Self::Ether => "ether_addr",
            Self::Port => "inet_service",
            Self::Interface => "ifname",
            Self::Protocol => "inet_proto",
            Self::State => "ct_state",
            Self::AddressType => "fib_addrtype",
            Self::Icmpv6Type => "icmpv6_type",
            Self::Mark => "mark",
        }
    }

    /// How many bytes its value is.
    #[must_use]
    pub fn length(self) -> usize {
        match self {
            Self::Ipv4 | Self::State | Self::AddressType | Self::Mark => 4,
            Self::Ipv6 | Self::Interface => 16,
            Self::Ether => 6,
            Self::Port => 2,
            Self::Protocol | Self::Icmpv6Type => 1,
        }
    }

    /// The order of its bytes as nft says it in a set's user data: the
    /// host's for an interface's name, a connection's state, an address's
    /// type and a mark, as the kernel's registers hold them; the network's
    /// for every other field.
    #[must_use]
    pub fn byte_order(self) -> u32 {
        match self {
            Self::Interface | Self::State | Self::AddressType | Self::Mark => HOST_ORDER,
            Self::Ipv4
            | Self::Ipv6
            | Self::Ether
            | Self::Port
            | Self::Protocol
            | Self::Icmpv6Type => NETWORK_ORDER,
        }
    }

    /// nft's number for it (`enum datatypes`, `src/datatype.h`), as nft
    /// 1.1.3 declares each in its batch (measured: `data/nft-netlink`).
    #[must_use]
    pub fn type_number(self) -> u32 {
        match self {
            Self::Ipv4 => 7,
            Self::Ipv6 => 8,
            Self::Ether => 9,
            Self::Port => 13,
            Self::Interface => 41,
            Self::Protocol => 12,
            Self::State => 26,
            Self::AddressType => 38,
            Self::Icmpv6Type => 29,
            Self::Mark => 19,
        }
    }

    /// Its value of `bytes`, which are its length.
    fn value(self, bytes: &[u8]) -> Option<Value> {
        Some(match self {
            Self::Ipv4 => Value::Ipv4(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?)),
            Self::Ipv6 => Value::Ipv6(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?)),
            Self::Ether => Value::Ether(<[u8; 6]>::try_from(bytes).ok()?),
            Self::Port => Value::Port(u16::from_be_bytes(<[u8; 2]>::try_from(bytes).ok()?)),
            Self::Interface => Value::Interface(<[u8; 16]>::try_from(bytes).ok()?),
            Self::Protocol => Value::Protocol(*<&[u8; 1]>::try_from(bytes).ok()?.first()?),
            Self::State => Value::State(u32::from_ne_bytes(<[u8; 4]>::try_from(bytes).ok()?)),
            Self::AddressType => {
                Value::AddressType(u32::from_ne_bytes(<[u8; 4]>::try_from(bytes).ok()?))
            }
            Self::Icmpv6Type => Value::Icmpv6Type(*<&[u8; 1]>::try_from(bytes).ok()?.first()?),
            Self::Mark => Value::Mark(u32::from_ne_bytes(<[u8; 4]>::try_from(bytes).ok()?)),
        })
    }

    /// Every field.
    const ALL: [Self; 10] = [
        Self::Ipv4,
        Self::Ipv6,
        Self::Ether,
        Self::Port,
        Self::Interface,
        Self::Protocol,
        Self::State,
        Self::AddressType,
        Self::Icmpv6Type,
        Self::Mark,
    ];
}

/// The value of one field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Value {
    /// An IPv4 address.
    Ipv4(Ipv4Addr),
    /// An IPv6 address.
    Ipv6(Ipv6Addr),
    /// A hardware address.
    Ether([u8; 6]),
    /// A port.
    Port(u16),
    /// An interface's name, as the kernel compares it: sixteen bytes,
    /// padded with nought ([`Value::interface`]).
    Interface([u8; 16]),
    /// A transport protocol's number.
    Protocol(u8),
    /// A connection's state's bit (`NF_CT_STATE_*_BIT`).
    State(u32),
    /// An address's type (`RTN_*`).
    AddressType(u32),
    /// An `ICMPv6` message's type.
    Icmpv6Type(u8),
    /// A mark.
    Mark(u32),
}

impl Value {
    /// The field it is a value of.
    #[must_use]
    pub fn field(&self) -> Field {
        match self {
            Self::Ipv4(_) => Field::Ipv4,
            Self::Ipv6(_) => Field::Ipv6,
            Self::Ether(_) => Field::Ether,
            Self::Port(_) => Field::Port,
            Self::Interface(_) => Field::Interface,
            Self::Protocol(_) => Field::Protocol,
            Self::State(_) => Field::State,
            Self::AddressType(_) => Field::AddressType,
            Self::Icmpv6Type(_) => Field::Icmpv6Type,
            Self::Mark(_) => Field::Mark,
        }
    }

    /// The value of an interface's `name`; none for a name longer than
    /// the fifteen bytes the kernel gives one (`IFNAMSIZ` less its NUL),
    /// or holding a NUL.
    #[must_use]
    pub fn interface(name: &str) -> Option<Self> {
        let mut bytes = [0; 16];
        (name.len() < bytes.len() && !name.contains('\0')).then(|| {
            bytes[..name.len()].copy_from_slice(name.as_bytes());
            Self::Interface(bytes)
        })
    }

    /// Its bytes, in network byte order, as the kernel compares them.
    fn bytes(&self) -> Vec<u8> {
        match self {
            Self::Ipv4(address) => address.octets().to_vec(),
            Self::Ipv6(address) => address.octets().to_vec(),
            Self::Ether(address) => address.to_vec(),
            Self::Port(port) => port.to_be_bytes().to_vec(),
            Self::Interface(name) => name.to_vec(),
            Self::Protocol(number) | Self::Icmpv6Type(number) => vec![*number],
            Self::State(number) | Self::AddressType(number) | Self::Mark(number) => {
                number.to_ne_bytes().to_vec()
            }
        }
    }
}

/// Why a key, a value of it or a set cannot be what it is asked to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// A key of no field, of more than five, or longer than the kernel's
    /// registers hold.
    #[error("a set's key has between one and five fields, of 64 bytes at most")]
    KeySize,
    /// Values that are not one of each of the key's fields, in its order.
    #[error("the values are not one of each of the key's fields, in its order")]
    Fields,
    /// Ranges of a key of several fields, which `nf_tables` holds by another
    /// kind of set than atomos writes.
    #[error("only a key of one field holds ranges")]
    RangedConcatenation,
    /// A range whose first value is beyond its last, or a value beyond the
    /// key's.
    #[error("a range's first value is beyond its last, or beyond the key's greatest")]
    Range,
    /// A set's name empty, longer than 255 bytes or holding a NUL.
    #[error("a set's name has between 1 and 255 bytes and no NUL")]
    Name,
}

/// A set's key: its fields, in order.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Key {
    fields: Vec<Field>,
}

impl Key {
    /// The key of `fields`.
    ///
    /// # Errors
    ///
    /// [`Refusal::KeySize`] for no field, more than five, or fields longer
    /// than the kernel's sixteen registers.
    pub fn new(fields: Vec<Field>) -> Result<Self, Refusal> {
        let key = Self { fields };
        if key.fields.is_empty() || key.fields.len() > MOST_FIELDS || key.length() > LONGEST_KEY {
            return Err(Refusal::KeySize);
        }
        Ok(key)
    }

    /// The key of one field.
    #[must_use]
    pub fn of(field: Field) -> Self {
        Self {
            fields: vec![field],
        }
    }

    /// Its fields.
    #[must_use]
    pub fn fields(&self) -> &[Field] {
        &self.fields
    }

    /// Whether it is a concatenation of several fields.
    fn concatenated(&self) -> bool {
        self.fields.len() > 1
    }

    /// The length the kernel holds it in: one field's own, or each field
    /// in whole registers.
    #[must_use]
    pub fn length(&self) -> usize {
        if self.concatenated() {
            self.fields
                .iter()
                .map(|field| field.length().next_multiple_of(4))
                .sum()
        } else {
            self.fields.iter().map(|field| field.length()).sum()
        }
    }

    /// nft's number for it: each field's six bits, the first highest.
    #[must_use]
    pub fn type_number(&self) -> u32 {
        self.fields
            .iter()
            .fold(0, |number, field| number << TYPE_BITS | field.type_number())
    }

    /// The bytes of `values`, one of each field in order.
    ///
    /// # Errors
    ///
    /// [`Refusal::Fields`] where they are not.
    pub fn bytes(&self, values: &[Value]) -> Result<Vec<u8>, Refusal> {
        if values.len() != self.fields.len()
            || values
                .iter()
                .zip(&self.fields)
                .any(|(value, field)| value.field() != *field)
        {
            return Err(Refusal::Fields);
        }
        let mut bytes = Vec::with_capacity(self.length());
        for value in values {
            bytes.extend(value.bytes());
            if self.concatenated() {
                bytes.resize(bytes.len().next_multiple_of(4), 0);
            }
        }
        Ok(bytes)
    }

    /// The values `bytes` hold, one of each field; none for bytes not of
    /// the key's length or with a register's padding not nought.
    #[must_use]
    pub fn values(&self, bytes: &[u8]) -> Option<Vec<Value>> {
        if bytes.len() != self.length() {
            return None;
        }
        let mut rest = bytes;
        let mut values = Vec::with_capacity(self.fields.len());
        for field in &self.fields {
            let taken = if self.concatenated() {
                field.length().next_multiple_of(4)
            } else {
                field.length()
            };
            let (own, after) = rest.split_at(taken);
            let (value, padding) = own.split_at(field.length());
            if padding.iter().any(|byte| *byte != 0) {
                return None;
            }
            values.push(field.value(value)?);
            rest = after;
        }
        Some(values)
    }
}

/// What a set's elements may be and how long each stays.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "four of the kernel's flags of a set, each on or off on its own (NFT_SET_*)"
)]
pub struct Flags {
    /// No element is added or taken away while a rule refers to it
    /// (`NFT_SET_CONSTANT`).
    pub constant: bool,
    /// Its elements are ranges (`NFT_SET_INTERVAL`).
    pub interval: bool,
    /// Its elements may have a timeout (`NFT_SET_TIMEOUT`).
    pub timeout: bool,
    /// Rules add to it as packets pass (`NFT_SET_EVAL`, nft's `dynamic`).
    pub dynamic: bool,
}

impl Flags {
    /// The kernel's bits.
    fn bits(self) -> u32 {
        [
            (self.constant, CONSTANT),
            (self.interval, INTERVAL),
            (self.timeout, TIMEOUT),
            (self.dynamic, EVALUATED),
        ]
        .into_iter()
        .filter(|(on, _)| *on)
        .fold(0, |bits, (_, bit)| bits | bit)
    }

    /// The flags of the kernel's `bits` atomos writes ([`WRITTEN`]); a set
    /// with any other is read as one atomos does not write before its
    /// flags are.
    fn of(bits: u32) -> Self {
        Self {
            constant: bits & CONSTANT != 0,
            interval: bits & INTERVAL != 0,
            timeout: bits & TIMEOUT != 0,
            dynamic: bits & EVALUATED != 0,
        }
    }
}

/// A set as it is declared: written by [`super::batch::Batch::declare`],
/// read back from a dump of the table's sets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Set {
    /// Its name.
    pub name: String,
    /// Its key.
    pub key: Key,
    /// Its flags.
    pub flags: Flags,
    /// How long an element stays where it is added with no timeout of its
    /// own; none for for ever.
    pub timeout: Option<Duration>,
    /// The most elements it holds; none for the kernel's choice.
    pub size: Option<u32>,
    /// How often the kernel looks for elements whose timeout ran out
    /// (`NFTA_SET_GC_INTERVAL`, whole milliseconds); none for the kernel's
    /// choice, which a dump then does not say.
    pub gc_interval: Option<Duration>,
}

impl Set {
    /// Its name, checked.
    ///
    /// # Errors
    ///
    /// [`Refusal::Name`] for a name `nf_tables` does not hold.
    pub(crate) fn checked_name(name: &str) -> Result<&str, Refusal> {
        if name.is_empty() || name.len() > LONGEST_NAME || name.contains('\0') {
            return Err(Refusal::Name);
        }
        Ok(name)
    }

    /// Its attributes after its table's name, as `NFT_MSG_NEWSET` takes
    /// them: `id` the number that names it within its transaction, which
    /// `nf_tables_newset` asks of every declaration.
    pub(crate) fn write(&self, writer: &mut Writer, id: u32) {
        self.write_as(writer, id, 0, None);
    }

    /// Its attributes, with `more` of the kernel's flags beside its own
    /// and, for a map, what each element's data is: those of a set of a
    /// rule's own ([`crate::nftables::expressions::Anonymous`]).
    pub(crate) fn write_as(&self, writer: &mut Writer, id: u32, more: u32, data: Option<Field>) {
        // A key of several fields whose elements are ranges is declared a
        // concatenation (`NFT_SET_CONCAT`) with its fields' lengths, as nft
        // declares one: the kernel holds it in the set kind that matches
        // ranges field by field (`nft_set_pipapo`). A key of several fields
        // matched exactly is one value of its whole length to the kernel's
        // hash, and is declared by its length alone.
        let ranged = self.key.concatenated() && self.flags.interval;
        let concatenation = if ranged { CONCATENATED } else { 0 };
        writer
            .string(SET_NAME, &self.name)
            .u32_network(SET_ID, id)
            .u32_network(
                SET_FLAGS,
                self.flags.bits() | concatenation | more | data.map_or(0, |_| MAP),
            )
            .u32_network(SET_KEY_TYPE, self.key.type_number())
            .u32_network(
                SET_KEY_LENGTH,
                u32::try_from(self.key.length()).unwrap_or(u32::MAX),
            );
        let orders = byte_orders(&self.key, data);
        if !orders.is_empty() {
            writer.put(SET_USERDATA, &orders);
        }
        if let Some(data) = data {
            writer
                .u32_network(SET_DATA_TYPE, data.type_number())
                .u32_network(
                    SET_DATA_LENGTH,
                    u32::try_from(data.length()).unwrap_or(u32::MAX),
                );
        }
        if let Some(timeout) = self.timeout {
            writer.put(SET_TIMEOUT, &milliseconds(timeout).to_be_bytes());
        }
        if let Some(interval) = self.gc_interval {
            writer.u32_network(
                SET_GC_INTERVAL,
                u32::try_from(milliseconds(interval)).unwrap_or(u32::MAX),
            );
        }
        if self.size.is_some() || ranged {
            writer.nest(SET_DESCRIPTION, |description| {
                if let Some(size) = self.size {
                    description.u32_network(DESCRIPTION_SIZE, size);
                }
                if ranged {
                    description.nest(DESCRIPTION_CONCATENATION, |fields| {
                        for field in &self.key.fields {
                            fields.nest(LIST_ELEMENT, |element| {
                                element.u32_network(
                                    FIELD_LENGTH,
                                    u32::try_from(field.length()).unwrap_or(u32::MAX),
                                );
                            });
                        }
                    });
                }
            });
        }
    }

    /// A set of a table's dump (`NFT_MSG_NEWSET`): its attributes, after
    /// `nfgenmsg`. An anonymous set, a rule's own, is named as one
    /// ([`Read::Anonymous`]); a set of a flag atomos does not write -- a
    /// map, an object map, one with expressions -- or of a key whose type
    /// is no sequence of the fields atomos writes, is named as foreign
    /// ([`Read::Foreign`]), never read as a set it might be mistaken for.
    pub(crate) fn read(bytes: &[u8]) -> Result<Read, Malformed> {
        let said = attributes::by_kind(bytes)?;
        let name = attributes::string_of(said.get(&SET_NAME).ok_or(Malformed)?)?;
        let table = attributes::string_of(said.get(&SET_TABLE).ok_or(Malformed)?)?;
        // The kernel says a set's flags and its key's type only where they
        // are not nought (`nf_tables_fill_set`).
        let said_or_none = |kind| {
            said.get(&kind)
                .map(|value| attributes::u32_network(value))
                .transpose()
                .map(Option::unwrap_or_default)
        };
        let flags = said_or_none(SET_FLAGS)?;
        let key_type = said_or_none(SET_KEY_TYPE)?;
        let length = attributes::u32_network(said.get(&SET_KEY_LENGTH).ok_or(Malformed)?)?;
        let timeout = said
            .get(&SET_TIMEOUT)
            .map(|value| attributes::u64_network(value))
            .transpose()?
            .map(Duration::from_millis);
        let gc_interval = said
            .get(&SET_GC_INTERVAL)
            .map(|value| attributes::u32_network(value))
            .transpose()?
            .map(|milliseconds| Duration::from_millis(u64::from(milliseconds)));
        let size = match said.get(&SET_DESCRIPTION) {
            Some(description) => attributes::by_kind(description)?
                .get(&DESCRIPTION_SIZE)
                .map(|size| attributes::u32_network(size))
                .transpose()?,
            None => None,
        };
        if flags & ANONYMOUS != 0 {
            return Ok(Read::Anonymous { table, name });
        }
        let key = key_of(key_type, length).filter(|_| flags & !WRITTEN == 0);
        Ok(match key {
            Some(key) => Read::Set {
                table,
                set: Self {
                    name,
                    key,
                    flags: Flags::of(flags),
                    timeout,
                    size,
                    gc_interval,
                },
            },
            None => Read::Foreign { table, name },
        })
    }
}

/// The user data nft reads a set's values by (libnftnl's type-length-values
/// of one byte each): the byte order of a key of one field and of a map's
/// data. Without it nft 1.1.3 shows a value of the host's order as the
/// network's -- an interface's name as `""`, a mark turned round -- in
/// `nft list` and matches nothing of it in `nft get element`, though the
/// kernel compares the bytes as they are. A key of several fields it reads
/// field by field by their types, and has none.
fn byte_orders(key: &Key, data: Option<Field>) -> Vec<u8> {
    let mut out = Vec::new();
    let mut put = |kind: u8, order: u32| {
        out.push(kind);
        out.push(4);
        out.extend_from_slice(&order.to_ne_bytes());
    };
    if let [field] = key.fields() {
        put(KEY_BYTE_ORDER, field.byte_order());
    }
    if let Some(data) = data {
        put(DATA_BYTE_ORDER, data.byte_order());
    }
    out
}

/// A set as a dump says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Read {
    /// A set of a key atomos writes, in `table`.
    Set {
        /// Its table's name.
        table: String,
        /// The set.
        set: Set,
    },
    /// An anonymous set: one a rule holds, which goes with the rule.
    Anonymous {
        /// Its table's name.
        table: String,
        /// Its name, which the kernel gives (`__set` and a number).
        name: String,
    },
    /// A set atomos does not write -- a map, an object map, one with
    /// expressions on its elements, a key of fields it has no word for --,
    /// named.
    Foreign {
        /// Its table's name.
        table: String,
        /// Its name.
        name: String,
    },
}

/// A set of a table's dump (`NFT_MSG_NEWSET`).
impl Readable for Read {
    fn read(message_type: u16, payload: &[u8]) -> Result<Self, Malformed> {
        if message_type != NEW_SET {
            return Err(Malformed);
        }
        Set::read(payload.get(HEADER..).ok_or(Malformed)?)
    }
}

/// The request for every set of a table (`NFT_MSG_GETSET` of its family
/// and name, asked as a dump).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sets {
    payload: Vec<u8>,
}

impl Sets {
    /// The request for the sets of `table`.
    ///
    /// # Errors
    ///
    /// [`Refusal::Name`] for a table's name `nf_tables` does not hold.
    pub fn of(table: &TableName) -> Result<Self, Refusal> {
        let mut writer = Writer::new();
        writer.string(SET_TABLE, table.checked()?);
        Ok(Self {
            payload: request(table, writer),
        })
    }
}

impl Payload for Sets {
    fn message_type(&self) -> u16 {
        GET_SET
    }

    fn write(&self, bytes: &mut Buffer) {
        bytes.extend_from_slice(&self.payload);
    }
}

/// The request for every element of a set (`NFT_MSG_GETSETELEM` of its
/// table and name, asked as a dump).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetElements {
    payload: Vec<u8>,
}

impl SetElements {
    /// The request for the elements of `set` of `table`.
    ///
    /// # Errors
    ///
    /// [`Refusal::Name`] for a name `nf_tables` does not hold.
    pub fn of(table: &TableName, set: &str) -> Result<Self, Refusal> {
        let mut writer = Writer::new();
        writer
            .string(LIST_TABLE, table.checked()?)
            .string(LIST_SET, Set::checked_name(set)?);
        Ok(Self {
            payload: request(table, writer),
        })
    }
}

impl Payload for SetElements {
    fn message_type(&self) -> u16 {
        GET_SET_ELEMENT
    }

    fn write(&self, bytes: &mut Buffer) {
        bytes.extend_from_slice(&self.payload);
    }
}

/// A request's payload: `nfgenmsg` of `table`'s family, then the
/// attributes `writer` holds, two names of 255 bytes at most and so never
/// overlong.
fn request(table: &TableName, writer: Writer) -> Vec<u8> {
    let mut payload = vec![table.family.number(), VERSION, 0, 0];
    payload.extend_from_slice(&writer.bytes().unwrap_or_default());
    payload
}

/// The key a set's type and length say: the fields nft's number names,
/// six bits each from the lowest, and their length the one the set says.
fn key_of(mut number: u32, length: u32) -> Option<Key> {
    let mut fields = Vec::new();
    while number != 0 {
        let field = Field::ALL
            .into_iter()
            .find(|field| field.type_number() == number & ((1 << TYPE_BITS) - 1))?;
        fields.insert(0, field);
        number >>= TYPE_BITS;
    }
    let key = Key::new(fields).ok()?;
    (u32::try_from(key.length()).ok()? == length).then_some(key)
}

/// An element as the kernel holds it. Its key is an address, a port or a
/// hardware address, no secret: its `Debug`, written by hand, says its
/// bytes in hexadecimal.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Element {
    /// Its key's bytes.
    pub key: Vec<u8>,
    /// Whether it ends a range of an interval set rather than begins one
    /// (`NFT_SET_ELEM_INTERVAL_END`): the range ends before its key.
    pub ends: bool,
    /// How long it stays from when it was added, where it was given one.
    pub timeout: Option<Duration>,
    /// What it maps to, where it is a map's (`NFTA_SET_ELEM_DATA`).
    pub data: Option<Vec<u8>>,
}

impl fmt::Debug for Element {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Element")
            .field("key", &format_args!("{:02x?}", self.key))
            .field("ends", &self.ends)
            .field("timeout", &self.timeout)
            .field("data", &format_args!("{:02x?}", self.data))
            .finish()
    }
}

impl Element {
    /// The element of `values`, of a key of their fields, for ever.
    ///
    /// # Errors
    ///
    /// [`Refusal::Fields`] for values that are not one of each field.
    pub fn of(key: &Key, values: &[Value]) -> Result<Self, Refusal> {
        Ok(Self {
            key: key.bytes(values)?,
            ends: false,
            timeout: None,
            data: None,
        })
    }

    /// Its attributes within `NFTA_LIST_ELEM`, as `NFT_MSG_NEWSETELEM` and
    /// `NFT_MSG_DESTROYSETELEM` take them.
    pub(crate) fn write(&self, writer: &mut Writer) {
        writer.nest(ELEMENT_KEY, |key| {
            key.put(DATA_VALUE, &self.key);
        });
        if let Some(data) = &self.data {
            writer.nest(ELEMENT_DATA, |value| {
                value.put(DATA_VALUE, data);
            });
        }
        if self.ends {
            writer.u32_network(ELEMENT_FLAGS, INTERVAL_END);
        }
        if let Some(timeout) = self.timeout {
            writer.put(ELEMENT_TIMEOUT, &milliseconds(timeout).to_be_bytes());
        }
    }

    /// The element `NFTA_LIST_ELEM` holds in a dump: its key, whether it
    /// ends a range, its timeout, and how long it has left where it has
    /// one.
    fn read(bytes: &[u8]) -> Result<Held, Malformed> {
        let said = attributes::by_kind(bytes)?;
        let key = attributes::by_kind(said.get(&ELEMENT_KEY).ok_or(Malformed)?)?
            .get(&DATA_VALUE)
            .ok_or(Malformed)?
            .to_vec();
        let flags = said
            .get(&ELEMENT_FLAGS)
            .map(|flags| attributes::u32_network(flags))
            .transpose()?
            .unwrap_or(0);
        let duration = |kind| {
            said.get(&kind)
                .map(|value| attributes::u64_network(value))
                .transpose()
                .map(|value| value.map(Duration::from_millis))
        };
        let data = match said.get(&ELEMENT_DATA) {
            Some(data) => Some(
                attributes::by_kind(data)?
                    .get(&DATA_VALUE)
                    .ok_or(Malformed)?
                    .to_vec(),
            ),
            None => None,
        };
        Ok(Held {
            element: Self {
                key,
                ends: flags & INTERVAL_END != 0,
                timeout: duration(ELEMENT_TIMEOUT)?,
                data,
            },
            left: duration(ELEMENT_EXPIRATION)?,
        })
    }
}

/// An element a dump says, with how long it has left.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// The element.
    pub element: Element,
    /// How long it has left, where it has a timeout.
    pub left: Option<Duration>,
}

/// The elements one message of a set's dump says (`NFT_MSG_NEWSETELEM`):
/// its table's and set's names and the elements, after `nfgenmsg`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Elements {
    /// The table's name.
    pub table: String,
    /// The set's name.
    pub set: String,
    /// The elements, in the kernel's order.
    pub elements: Vec<Held>,
}

impl Elements {
    /// The message's attributes read.
    pub(crate) fn read(bytes: &[u8]) -> Result<Self, Malformed> {
        let said = attributes::by_kind(bytes)?;
        let elements = match said.get(&LIST_ELEMENTS) {
            Some(list) => attributes::read(list)?
                .into_iter()
                .map(|element| {
                    if element.kind != LIST_ELEMENT {
                        return Err(Malformed);
                    }
                    Element::read(element.value)
                })
                .collect::<Result<_, _>>()?,
            None => Vec::new(),
        };
        Ok(Self {
            table: attributes::string_of(said.get(&LIST_TABLE).ok_or(Malformed)?)?,
            set: attributes::string_of(said.get(&LIST_SET).ok_or(Malformed)?)?,
            elements,
        })
    }
}

/// The elements one message of a set's dump says
/// (`NFT_MSG_NEWSETELEM`).
impl Readable for Elements {
    fn read(message_type: u16, payload: &[u8]) -> Result<Self, Malformed> {
        if message_type != NEW_SET_ELEMENT {
            return Err(Malformed);
        }
        Self::read(payload.get(HEADER..).ok_or(Malformed)?)
    }
}

/// A closed range of a one-field key's values, each as the number its
/// bytes are in network byte order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Range {
    /// Its first value.
    pub first: u128,
    /// Its last value.
    pub last: u128,
}

/// The greatest number a key of `length` bytes holds.
fn greatest(length: usize) -> u128 {
    if length >= 16 {
        u128::MAX
    } else {
        (1_u128 << (8 * length)) - 1
    }
}

/// `number` as the key's `length` bytes, in network byte order.
fn number_bytes(number: u128, length: usize) -> Vec<u8> {
    number.to_be_bytes()[16 - length.min(16)..].to_vec()
}

/// The number `bytes` are in network byte order; none beyond sixteen.
fn bytes_number(bytes: &[u8]) -> Option<u128> {
    (bytes.len() <= 16).then(|| {
        bytes
            .iter()
            .fold(0_u128, |number, byte| (number << 8) | u128::from(*byte))
    })
}

/// `ranges` as one, each set of ranges that overlap or touch made one, in
/// order: the form an interval set holds them in.
#[must_use]
pub fn merged(ranges: &[Range]) -> Vec<Range> {
    let mut sorted = ranges.to_vec();
    sorted.sort_unstable();
    let mut merged: Vec<Range> = Vec::with_capacity(sorted.len());
    for range in sorted {
        match merged.last_mut() {
            Some(last) if range.first <= last.last.saturating_add(1) => {
                last.last = last.last.max(range.last);
            }
            _ => merged.push(range),
        }
    }
    merged
}

/// The elements an interval set of `key` holds `ranges` as: each merged
/// range's first value, and the value after its last marked as an end
/// where it has one; each with `timeout`.
///
/// # Errors
///
/// [`Refusal::RangedConcatenation`] for a key of several fields;
/// [`Refusal::Range`] for a range whose first value is beyond its last or
/// beyond the key's greatest.
pub fn intervals(
    key: &Key,
    ranges: &[Range],
    timeout: Option<Duration>,
) -> Result<Vec<Element>, Refusal> {
    if key.concatenated() {
        return Err(Refusal::RangedConcatenation);
    }
    let length = key.length();
    let most = greatest(length);
    if ranges
        .iter()
        .any(|range| range.first > range.last || range.last > most)
    {
        return Err(Refusal::Range);
    }
    let mut elements = Vec::new();
    for range in merged(ranges) {
        elements.push(Element {
            key: number_bytes(range.first, length),
            ends: false,
            timeout,
            data: None,
        });
        if range.last < most {
            elements.push(Element {
                key: number_bytes(range.last + 1, length),
                ends: true,
                timeout,
                data: None,
            });
        }
    }
    Ok(elements)
}

/// The ranges an interval set's `elements` cover, as the kernel matches a
/// value -- by the nearest element at or below it, which covers it where
/// it begins a range --, merged: a range runs from an element that begins
/// one to the value before the next element, or to the key's greatest
/// where none follows; an end with no range open covers nothing.
///
/// # Errors
///
/// [`Malformed`] for an element whose key is not the key's length.
pub fn ranges(key: &Key, elements: &[Element]) -> Result<Vec<Range>, Malformed> {
    let length = key.length();
    let mut numbered = elements
        .iter()
        .map(|element| {
            if element.key.len() != length {
                return Err(Malformed);
            }
            bytes_number(&element.key)
                .map(|number| (number, element.ends))
                .ok_or(Malformed)
        })
        .collect::<Result<Vec<_>, _>>()?;
    numbered.sort_unstable();
    let mut ranges = Vec::new();
    let mut open: Option<u128> = None;
    for (number, ends) in numbered {
        if let Some(first) = open.take()
            && number > first
        {
            ranges.push(Range {
                first,
                last: number - 1,
            });
        }
        if !ends {
            open = Some(number);
        }
    }
    if let Some(first) = open {
        ranges.push(Range {
            first,
            last: greatest(length),
        });
    }
    Ok(merged(&ranges))
}

/// `duration` in whole milliseconds, as `nf_tables` counts a timeout; the
/// most a number holds for longer.
fn milliseconds(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::time::Duration;

    use proptest::prelude::{any, proptest};

    use super::{
        Element, Elements, Field, Flags, Held, Key, Range, Read, Refusal, Set, SetElements, Sets,
        Value, intervals, key_of, merged, ranges,
    };
    use crate::attributes::{self, Writer};
    use crate::flags::DUMP;
    use crate::nftables::{TableFamily, TableName};
    use crate::{Heard, Payload, Readable, Requests};

    /// A set's timeout, an element's and what the element has left, in
    /// the milliseconds the kernel's attributes say them in.
    const SET_TIMEOUT: u64 = 600_000;
    const ELEMENT_TIMEOUT: u64 = 30_000;
    const LEFT: u64 = 29_500;

    fn ipv4() -> Key {
        Key::of(Field::Ipv4)
    }

    fn range(first: u128, last: u128) -> Range {
        Range { first, last }
    }

    /// Verifies: REQ-NETLINK-41. Technique: partition. Oracle: specification.
    /// A key of one field is its own length; a concatenation gives each
    /// field whole registers, padded with nought, as
    /// `nft_set_desc_concat` reads them; and its bytes read back as its
    /// values.
    #[test]
    fn a_key_is_its_fields_in_registers_and_reads_back_as_its_values() {
        assert_eq!(ipv4().length(), 4);
        assert_eq!(Key::of(Field::Ether).length(), 6);
        assert_eq!(Key::of(Field::Port).length(), 2);
        let pair = Key::new(vec![Field::Ipv4, Field::Port]).expect("a key");
        assert_eq!(pair.length(), 8);
        let values = [Value::Ipv4(Ipv4Addr::new(192, 0, 2, 7)), Value::Port(51820)];
        let bytes = pair.bytes(&values).expect("its fields");
        assert_eq!(bytes, [192, 0, 2, 7, 0xca, 0x6c, 0, 0]);
        assert_eq!(pair.values(&bytes), Some(values.to_vec()));
        let hardware = Key::new(vec![Field::Ether, Field::Ipv6]).expect("a key");
        assert_eq!(hardware.length(), 24);
        let values = [
            Value::Ether([2, 0, 0, 0, 0, 1]),
            Value::Ipv6(Ipv6Addr::LOCALHOST),
        ];
        let bytes = hardware.bytes(&values).expect("its fields");
        assert_eq!(&bytes[6..8], [0, 0]);
        assert_eq!(hardware.values(&bytes), Some(values.to_vec()));
        // Padding that is not nought, or bytes of another length, are no
        // values of the key.
        let mut padded = pair.bytes(&[Value::Ipv4(Ipv4Addr::LOCALHOST), Value::Port(22)]);
        padded.as_mut().expect("its fields")[7] = 1;
        assert_eq!(pair.values(&padded.expect("its fields")), None);
        assert_eq!(pair.values(&[0; 6]), None);
    }

    /// Verifies: REQ-NETLINK-41. Technique: exhaustive over the fields.
    /// Oracle: specification (nft's words, `src/datatype.h`).
    /// Every field has nft's word, and a value of it is its field's and
    /// reads back from the bytes of a key of that field alone.
    #[test]
    fn every_field_is_named_as_nft_names_it_and_its_value_reads_back() {
        let values = [
            Value::Ipv4(Ipv4Addr::new(192, 0, 2, 1)),
            Value::Ipv6(Ipv6Addr::LOCALHOST),
            Value::Ether([2, 0, 0, 0, 0, 1]),
            Value::Port(53),
            Value::interface("lan").expect("a name"),
            Value::Protocol(6),
            Value::State(8),
            Value::AddressType(2),
            Value::Icmpv6Type(135),
            Value::Mark(7),
        ];
        assert_eq!(values.map(|value| value.field()), Field::ALL);
        assert_eq!(
            Field::ALL.map(Field::word),
            [
                "ipv4_addr",
                "ipv6_addr",
                "ether_addr",
                "inet_service",
                "ifname",
                "inet_proto",
                "ct_state",
                "fib_addrtype",
                "icmpv6_type",
                "mark"
            ]
        );
        for value in values {
            let key = Key::of(value.field());
            let bytes = key.bytes(&[value]).expect("its field");
            assert_eq!(bytes.len(), value.field().length(), "{value:?}");
            assert_eq!(key.values(&bytes), Some(vec![value]), "{value:?}");
        }
    }

    /// Verifies: REQ-NETLINK-41. Technique: boundary. Oracle: specification.
    /// A key has a field at least, five at most, and no more than the
    /// kernel's sixteen registers; values are one of each field in the
    /// key's order.
    #[test]
    fn a_key_holds_between_one_and_five_fields_within_sixteen_registers() {
        assert_eq!(Key::new(Vec::new()), Err(Refusal::KeySize));
        assert!(Key::new(vec![Field::Ipv6; 4]).is_ok());
        assert_eq!(Key::new(vec![Field::Ipv6; 5]), Err(Refusal::KeySize));
        let five = Key::new(vec![Field::Port; 5]).expect("five fields");
        assert_eq!(key_of(five.type_number(), 20), Some(five));
        assert_eq!(Key::new(vec![Field::Port; 6]), Err(Refusal::KeySize));
        let pair = Key::new(vec![Field::Ipv4, Field::Port]).expect("a key");
        assert_eq!(
            pair.bytes(&[Value::Port(1), Value::Ipv4(Ipv4Addr::LOCALHOST)]),
            Err(Refusal::Fields)
        );
        assert_eq!(
            pair.bytes(&[Value::Ipv4(Ipv4Addr::LOCALHOST)]),
            Err(Refusal::Fields)
        );
    }

    /// Verifies: REQ-NETLINK-41. Technique: partition. Oracle: specification.
    /// nft's numbers for the fields (`src/datatype.h`), six bits each with
    /// the first field highest, and read back to the same key where the
    /// length agrees.
    #[test]
    fn a_key_s_type_is_nft_s_number_and_reads_back() {
        assert_eq!(ipv4().type_number(), 7);
        assert_eq!(Key::of(Field::Ipv6).type_number(), 8);
        assert_eq!(Key::of(Field::Ether).type_number(), 9);
        assert_eq!(Key::of(Field::Port).type_number(), 13);
        let pair = Key::new(vec![Field::Ipv4, Field::Port]).expect("a key");
        // `ipv4_addr` (7) in the six bits above `inet_service` (13).
        assert_eq!(pair.type_number(), 0x1cd);
        assert_eq!(key_of(0x1cd, 8), Some(pair));
        assert_eq!(key_of(7, 4), Some(ipv4()));
        // A length that is not the key's, a number of no field, none.
        assert_eq!(key_of(7, 8), None);
        assert_eq!(key_of(5, 4), None);
        assert_eq!(key_of(0, 0), None);
        let words = [Field::Ipv4, Field::Ipv6, Field::Ether, Field::Port].map(Field::word);
        assert_eq!(
            words,
            ["ipv4_addr", "ipv6_addr", "ether_addr", "inet_service"]
        );
    }

    /// Verifies: REQ-NETLINK-42. Technique: partition. Oracle: specification.
    /// A range is its first value and the value after its last marked as
    /// an end; one that reaches the greatest value has no end; ranges that
    /// overlap or touch are written as one.
    #[test]
    fn ranges_are_written_as_the_kernel_s_interval_set_holds_them() {
        let written = intervals(
            &ipv4(),
            &[
                range(0x0a00_0000, 0x0aff_ffff),
                range(0x0b00_0000, 0x0b00_00ff),
            ],
            None,
        )
        .expect("ranges");
        assert_eq!(
            written,
            [
                Element {
                    key: vec![10, 0, 0, 0],
                    ends: false,
                    timeout: None,
                    data: None,
                },
                Element {
                    key: vec![11, 0, 1, 0],
                    ends: true,
                    timeout: None,
                    data: None,
                },
            ]
        );
        let top = intervals(&ipv4(), &[range(0xe000_0000, 0xffff_ffff)], None).expect("ranges");
        assert_eq!(top.len(), 1);
        assert_eq!(
            intervals(&ipv4(), &[range(2, 1)], None),
            Err(Refusal::Range)
        );
        assert_eq!(
            intervals(&ipv4(), &[range(0, 1 << 32)], None),
            Err(Refusal::Range)
        );
        let pair = Key::new(vec![Field::Ipv4, Field::Port]).expect("a key");
        assert_eq!(
            intervals(&pair, &[range(0, 1)], None),
            Err(Refusal::RangedConcatenation)
        );
        let whole = intervals(&Key::of(Field::Ipv6), &[range(0, u128::MAX)], None);
        assert_eq!(whole.expect("ranges").len(), 1);
    }

    /// Verifies: REQ-NETLINK-42. Technique: partition. Oracle: specification.
    /// Elements are read as the ranges the kernel matches by them: two
    /// beginnings one after the other (nft's form of touching ranges), an
    /// end before any beginning (covering nothing), a last beginning that
    /// runs to the greatest value.
    #[test]
    fn elements_are_read_as_the_ranges_the_kernel_matches_by_them() {
        let element = |key: [u8; 4], ends| Element {
            key: key.to_vec(),
            ends,
            timeout: None,
            data: None,
        };
        let read = ranges(
            &ipv4(),
            &[
                element([0, 0, 0, 0], true),
                element([10, 0, 0, 0], false),
                element([11, 0, 0, 0], false),
                element([12, 0, 0, 0], true),
                element([224, 0, 0, 0], false),
            ],
        )
        .expect("ranges");
        assert_eq!(
            read,
            [
                range(0x0a00_0000, 0x0bff_ffff),
                range(0xe000_0000, 0xffff_ffff)
            ]
        );
        assert!(ranges(&ipv4(), &[element([1, 2, 3, 4], false)]).is_ok());
        let short = Element {
            key: vec![1, 2],
            ends: false,
            timeout: None,
            data: None,
        };
        assert!(ranges(&ipv4(), &[short]).is_err());
    }

    /// Verifies: REQ-NETLINK-41. Technique: partition. Oracle: specification.
    /// A set's declaration as `NFT_MSG_NEWSET` takes it -- name, flags, key
    /// type and length, timeout in milliseconds, its size and a
    /// concatenation's fields in its description --, read back as the
    /// same set of the table a dump names.
    #[test]
    fn a_set_is_written_as_nf_tables_takes_it_and_read_back_whole() {
        let set = Set {
            name: "attested".to_owned(),
            key: Key::new(vec![Field::Ipv4, Field::Port]).expect("a key"),
            flags: Flags {
                timeout: true,
                dynamic: true,
                ..Flags::default()
            },
            timeout: Some(Duration::from_millis(SET_TIMEOUT)),
            size: Some(65535),
            gc_interval: None,
        };
        let mut writer = Writer::new();
        writer.string(super::SET_TABLE, "atomos");
        set.write(&mut writer, 3);
        let bytes = writer.bytes().expect("written");
        let said = attributes::by_kind(&bytes).expect("attributes");
        assert_eq!(
            attributes::u32_network(said[&super::SET_FLAGS]),
            Ok(0x10 | 0x20)
        );
        assert_eq!(
            attributes::u64_network(said[&super::SET_TIMEOUT]),
            Ok(600_000)
        );
        assert_eq!(attributes::u32_network(said[&super::SET_ID]), Ok(3));
        let description = attributes::by_kind(said[&super::SET_DESCRIPTION]).expect("nested");
        assert_eq!(
            attributes::u32_network(description[&super::DESCRIPTION_SIZE]),
            Ok(65535)
        );
        assert!(!description.contains_key(&super::DESCRIPTION_CONCATENATION));
        // Ranges of a concatenation: declared one, with its fields'
        // lengths.
        let ranged = Set {
            flags: Flags {
                interval: true,
                ..Flags::default()
            },
            size: None,
            gc_interval: None,
            ..set.clone()
        };
        let mut writer = Writer::new();
        ranged.write(&mut writer, 4);
        let bytes_ranged = writer.bytes().expect("written");
        let said_ranged = attributes::by_kind(&bytes_ranged).expect("attributes");
        assert_eq!(
            attributes::u32_network(said_ranged[&super::SET_FLAGS]),
            Ok(0x04 | 0x80)
        );
        let description =
            attributes::by_kind(said_ranged[&super::SET_DESCRIPTION]).expect("nested");
        assert!(!description.contains_key(&super::DESCRIPTION_SIZE));
        let fields = attributes::read(description[&super::DESCRIPTION_CONCATENATION])
            .expect("fields")
            .into_iter()
            .map(|field| {
                let said = attributes::by_kind(field.value).expect("a field");
                attributes::u32_network(said[&super::FIELD_LENGTH]).expect("a length")
            })
            .collect::<Vec<_>>();
        assert_eq!(fields, [4, 2]);
        assert_eq!(
            Set::read(&bytes),
            Ok(Read::Set {
                table: "atomos".to_owned(),
                set
            })
        );
    }

    /// Verifies: REQ-NETLINK-41. Technique: partition -- a key of one field
    /// in the host's order, one in the network's, a key of two fields, and
    /// a map whose data is a mark. Oracle: the numbers of the headers, not
    /// the module's constants -- `NFTA_SET_USERDATA` 13 (Linux's
    /// `nf_tables.h`), libnftnl's `NFTNL_UDATA_SET_KEYBYTEORDER` 0 and
    /// `_DATABYTEORDER` 1, nft's `BYTEORDER_HOST_ENDIAN` 1 and
    /// `BYTEORDER_BIG_ENDIAN` 2 (nftables 1.1.3) -- and nft 1.1.3, which
    /// without them lists a set of interfaces' names as `{ "", "" }` and a
    /// mark map's marks turned round. A set says the byte order of a key
    /// of one field and of a map's data as nft reads it; a key of several
    /// fields says none.
    #[test]
    fn a_set_says_the_byte_order_nft_reads_its_key_and_data_by() {
        let user_data = |key: Vec<Field>, data: Option<Field>| {
            let set = Set {
                name: "named".to_owned(),
                key: Key::new(key).expect("a key"),
                flags: Flags::default(),
                timeout: None,
                size: None,
                gc_interval: None,
            };
            let mut writer = Writer::new();
            set.write_as(&mut writer, 1, 0, data);
            let bytes = writer.bytes().expect("written");
            attributes::by_kind(&bytes)
                .expect("attributes")
                .get(&13)
                .map(|said| said.to_vec())
        };
        // A type-length-value: the kind, four bytes, the order as the
        // host writes a number.
        let order = |kind: u8, order: u32| {
            let mut said = vec![kind, 4];
            said.extend_from_slice(&order.to_ne_bytes());
            said
        };
        let (key, data, host, network) = (0, 1, 1, 2);
        assert_eq!(
            user_data(vec![Field::Interface], None),
            Some(order(key, host))
        );
        assert_eq!(
            user_data(vec![Field::Ipv4], None),
            Some(order(key, network))
        );
        assert_eq!(user_data(vec![Field::Ipv4, Field::Port], None), None);
        let mut both = order(key, host);
        both.extend(order(data, host));
        assert_eq!(
            user_data(vec![Field::Interface], Some(Field::Mark)),
            Some(both)
        );
        for field in [Field::State, Field::AddressType, Field::Mark] {
            assert_eq!(field.byte_order(), host, "{field:?}");
        }
        for field in [
            Field::Ipv6,
            Field::Ether,
            Field::Port,
            Field::Protocol,
            Field::Icmpv6Type,
        ] {
            assert_eq!(field.byte_order(), network, "{field:?}");
        }
    }

    /// The attributes of a set named `name` in the table `kube-proxy`
    /// with the kernel's `flags`, a key of `key_type`, four bytes long.
    fn said_set(name: &str, flags: u32, key_type: u32) -> Vec<u8> {
        let mut writer = Writer::new();
        writer
            .string(super::SET_TABLE, "kube-proxy")
            .string(super::SET_NAME, name)
            .u32_network(super::SET_FLAGS, flags)
            .u32_network(super::SET_KEY_TYPE, key_type)
            .u32_network(super::SET_KEY_LENGTH, 4);
        writer.bytes().expect("written").into_vec()
    }

    /// Verifies: REQ-NETLINK-41. Technique: partition. Oracle: specification.
    /// An anonymous set is named as one; a set of a flag atomos does not
    /// write -- a map, an object map, expressions on its elements -- or of
    /// a key atomos does not write is named as foreign, never misread as
    /// the set of the same key it might be taken for; one without flags or
    /// a key's type is read as the kernel says it, the attributes left out
    /// where they are nought; a name `nf_tables` does not hold is refused.
    #[test]
    fn a_set_is_read_as_the_kernel_says_it_and_a_foreign_one_named() {
        // An anonymous set, whatever its key, goes with its rule.
        for key_type in [7, 4] {
            assert_eq!(
                Set::read(&said_set("__set0", 0x1 | 0x2, key_type)),
                Ok(Read::Anonymous {
                    table: "kube-proxy".to_owned(),
                    name: "__set0".to_owned()
                })
            );
        }
        // A map (0x8), an object map (0x40), a set with expressions
        // (0x100) of an IPv4 key, and a set of no key atomos writes.
        for (flags, key_type) in [(0x8, 7), (0x40, 7), (0x100, 7), (0, 4)] {
            assert_eq!(
                Set::read(&said_set("seen", flags, key_type)),
                Ok(Read::Foreign {
                    table: "kube-proxy".to_owned(),
                    name: "seen".to_owned()
                }),
                "{flags:#x} {key_type}"
            );
        }
        // Each flag atomos writes alone is read as the set it is.
        for flags in [0x2, 0x4, 0x10, 0x20] {
            assert!(
                matches!(Set::read(&said_set("seen", flags, 7)), Ok(Read::Set { .. })),
                "{flags:#x}"
            );
        }
        assert!(Set::read(&[]).is_err());
        // A set of no flags, as the kernel says it: without the attribute
        // (the dump of a set of `atomos-netlink`'s kernel test, Linux
        // 6.12.122, beside its handle and an empty description).
        let mut writer = Writer::new();
        writer
            .string(super::SET_TABLE, "again")
            .string(super::SET_NAME, "listed")
            .put(16 | 0x4000, &1_u64.to_be_bytes())
            .u32_network(super::SET_KEY_TYPE, 7)
            .u32_network(super::SET_KEY_LENGTH, 4)
            .nest(super::SET_DESCRIPTION, |_| {});
        assert_eq!(
            Set::read(&writer.bytes().expect("written")),
            Ok(Read::Set {
                table: "again".to_owned(),
                set: Set {
                    name: "listed".to_owned(),
                    key: ipv4(),
                    flags: Flags::default(),
                    timeout: None,
                    size: None,
                    gc_interval: None,
                }
            })
        );
        assert_eq!(Set::checked_name(""), Err(Refusal::Name));
        assert_eq!(Set::checked_name(&"s".repeat(256)), Err(Refusal::Name));
        assert_eq!(Set::checked_name("a\0b"), Err(Refusal::Name));
        assert_eq!(Set::checked_name("ipv6.links"), Ok("ipv6.links"));
    }

    /// Verifies: REQ-NETLINK-43. Technique: partition. Oracle: specification.
    /// An element's key, end and timeout as the kernel writes them in a
    /// dump, with what it has left; a list of another kind refuses the
    /// message.
    #[test]
    fn a_dump_s_elements_are_read_with_their_timeouts() {
        let mut writer = Writer::new();
        writer
            .string(super::LIST_TABLE, "atomos")
            .string(super::LIST_SET, "steer")
            .nest(super::LIST_ELEMENTS, |list| {
                list.nest(super::LIST_ELEMENT, |element| {
                    Element {
                        key: vec![192, 0, 2, 1],
                        ends: true,
                        timeout: Some(Duration::from_millis(ELEMENT_TIMEOUT)),
                        data: None,
                    }
                    .write(element);
                    element.put(super::ELEMENT_EXPIRATION, &LEFT.to_be_bytes());
                });
            });
        assert_eq!(
            Elements::read(&writer.bytes().expect("written")),
            Ok(Elements {
                table: "atomos".to_owned(),
                set: "steer".to_owned(),
                elements: vec![Held {
                    element: Element {
                        key: vec![192, 0, 2, 1],
                        ends: true,
                        timeout: Some(Duration::from_millis(ELEMENT_TIMEOUT)),
                        data: None,
                    },
                    left: Some(Duration::from_millis(LEFT)),
                }],
            })
        );
        let mut writer = Writer::new();
        writer
            .string(super::LIST_TABLE, "atomos")
            .string(super::LIST_SET, "steer")
            .nest(super::LIST_ELEMENTS, |list| {
                list.nest(2, |_| {});
            });
        assert!(Elements::read(&writer.bytes().expect("written")).is_err());
        let mut writer = Writer::new();
        writer
            .string(super::LIST_TABLE, "atomos")
            .string(super::LIST_SET, "empty");
        assert_eq!(
            Elements::read(&writer.bytes().expect("written")).map(|read| read.elements),
            Ok(Vec::new())
        );
    }

    /// Verifies: REQ-NETLINK-43. Technique: partition. Oracle: specification.
    /// The requests for a table's sets and a set's elements: `GETSET` and
    /// `GETSETELEM` of the table's family, naming it and the set; and the
    /// fuzz target's seeds read as the dumps they stand for -- a set with
    /// its timeout, and two elements, a beginning and an end, that cover
    /// one range.
    #[test]
    fn the_dumps_are_asked_by_name_and_their_seeds_read_back() {
        let table = TableName {
            family: TableFamily::Inet,
            name: "atomos".to_owned(),
        };
        let sets = Sets::of(&table).expect("a name");
        assert_eq!(sets.message_type(), 0x0a0a);
        let asked = Requests::default().framed(&sets, DUMP);
        assert_eq!(&asked.bytes()[16..20], [1, 0, 0, 0]);
        let said = attributes::by_kind(&asked.bytes()[20..]).expect("attributes");
        assert_eq!(
            attributes::string_of(said[&super::SET_TABLE]),
            Ok("atomos".to_owned())
        );
        let mut read: Vec<Read> = Vec::new();
        let heard = asked
            .answer()
            .read(&crate::seed("read_nftables_sets", "sets.bin"), |set| {
                read.push(set);
            });
        assert_eq!(heard.expect("read"), Heard::Dumped);
        assert_eq!(
            read,
            [Read::Set {
                table: "atomos".to_owned(),
                set: Set {
                    name: "listed".to_owned(),
                    key: Key::of(Field::Ipv4),
                    flags: Flags {
                        timeout: true,
                        ..Flags::default()
                    },
                    timeout: Some(Duration::from_millis(SET_TIMEOUT)),
                    size: None,
                    gc_interval: None,
                }
            }]
        );
        let elements = SetElements::of(&table, "listed").expect("names");
        assert_eq!(elements.message_type(), 0x0a0d);
        let asked = Requests::default().framed(&elements, DUMP);
        let said = attributes::by_kind(&asked.bytes()[20..]).expect("attributes");
        assert_eq!(
            attributes::string_of(said[&super::LIST_SET]),
            Ok("listed".to_owned())
        );
        let mut read: Vec<Elements> = Vec::new();
        let heard =
            asked
                .answer()
                .read(&crate::seed("read_nftables_sets", "elements.bin"), |list| {
                    read.push(list);
                });
        assert_eq!(heard.expect("read"), Heard::Dumped);
        let held = read
            .into_iter()
            .flat_map(|list| list.elements)
            .map(|held| held.element)
            .collect::<Vec<_>>();
        assert_eq!(
            ranges(&ipv4(), &held),
            Ok(vec![range(0xc000_0201, 0xc633_63ff)])
        );
        assert!(
            Sets::of(&TableName {
                family: TableFamily::Inet,
                name: String::new()
            })
            .is_err()
        );
        assert!(SetElements::of(&table, "").is_err());
    }

    /// Verifies: REQ-NETLINK-43, REQ-NETLINK-4. Technique: partition. Oracle: specification.
    /// A message of another type, or without its `nfgenmsg`, is no set
    /// and no list of elements.
    #[test]
    fn a_message_of_another_type_is_no_set_and_no_list() {
        assert!(<Read as Readable>::read(0x0a00, &[1, 0, 0, 0]).is_err());
        assert!(<Elements as Readable>::read(0x0a00, &[1, 0, 0, 0]).is_err());
        assert!(<Read as Readable>::read(0x0a09, &[1, 0]).is_err());
        assert!(<Elements as Readable>::read(0x0a0c, &[1, 0]).is_err());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-NETLINK-42. Technique: property. Oracle: invariant.
        /// Property: any ranges written as an interval set's elements read
        /// back as the same values -- their merge -- and the merge covers
        /// a value exactly where some range does.
        #[test]
        fn ranges_written_read_back_as_the_values_they_cover(
            spans in proptest::collection::vec((any::<u32>(), 0_u32..4096), 0..24),
            probes in proptest::collection::vec(any::<u32>(), 0..32),
        ) {
            let given = spans
                .iter()
                .map(|(first, width)| {
                    let first = u128::from(*first);
                    range(first, (first + u128::from(*width)).min(u128::from(u32::MAX)))
                })
                .collect::<Vec<_>>();
            let elements = intervals(&ipv4(), &given, None).expect("ranges");
            let read = ranges(&ipv4(), &elements).expect("read");
            assert_eq!(read, merged(&given));
            for pair in read.windows(2) {
                assert!(pair[0].last + 1 < pair[1].first);
            }
            for probe in probes {
                let probe = u128::from(probe);
                let within = |list: &[Range]| list.iter().any(|r| r.first <= probe && probe <= r.last);
                assert_eq!(within(&read), within(&given));
            }
        }

        /// Verifies: REQ-NETLINK-43. Technique: property. Oracle: invariant.
        /// Property: any bytes are read as a set, a set's elements, or
        /// refused, never a panic.
        #[test]
        fn any_bytes_are_read_as_sets_or_elements_or_refused(
            bytes in proptest::collection::vec(any::<u8>(), 0..256),
        ) {
            let _ = Set::read(&bytes);
            let _ = Elements::read(&bytes);
        }
    }

    /// An element says its key's bytes in hexadecimal: an address, no
    /// secret.
    #[test]
    fn an_element_says_its_key_in_hexadecimal() {
        let element = Element::of(
            &Key::of(Field::Ipv4),
            &[Value::Ipv4(Ipv4Addr::new(192, 0, 2, 10))],
        )
        .expect("an element");
        assert_eq!(
            format!("{element:?}"),
            "Element { key: [c0, 00, 02, 0a], ends: false, timeout: None, data: None }"
        );
    }

    /// Verifies: REQ-NETLINK-41, REQ-NETLINK-43. Technique: partition.
    /// Oracle: specification.
    /// A key of one field says its field and reads its value with no
    /// register's padding; a set's timeout or size, or an element's flags,
    /// of another width than the kernel's is refused, never misread.
    #[test]
    fn a_key_of_one_field_reads_unpadded_and_an_attribute_of_another_width_is_refused() {
        let port = Key::of(Field::Port);
        assert_eq!(port.fields(), [Field::Port]);
        assert_eq!(port.values(&[0, 80]), Some(vec![Value::Port(80)]));
        assert_eq!(port.values(&[0, 80, 0, 0]), None);
        let set = |kind: u16, value: &[u8]| {
            let mut writer = Writer::new();
            writer
                .string(super::SET_TABLE, "atomos")
                .string(super::SET_NAME, "steer")
                .u32_network(super::SET_KEY_TYPE, 7)
                .u32_network(super::SET_KEY_LENGTH, 4);
            if kind == super::SET_DESCRIPTION {
                writer.nest(kind, |description| {
                    description.put(super::DESCRIPTION_SIZE, value);
                });
            } else {
                writer.put(kind, value);
            }
            Set::read(&writer.bytes().expect("written"))
        };
        assert!(set(super::SET_TIMEOUT, &[0, 0, 0, 1]).is_err());
        assert!(set(super::SET_DESCRIPTION, &[0, 1]).is_err());
        assert!(set(super::SET_TIMEOUT, &1_u64.to_be_bytes()).is_ok());
        assert!(set(super::SET_GC_INTERVAL, &[0, 1]).is_err());
        assert!(set(super::SET_GC_INTERVAL, &60_000_u32.to_be_bytes()).is_ok());
        let mut writer = Writer::new();
        writer
            .string(super::LIST_TABLE, "atomos")
            .string(super::LIST_SET, "steer")
            .nest(super::LIST_ELEMENTS, |list| {
                list.nest(super::LIST_ELEMENT, |element| {
                    element
                        .nest(super::ELEMENT_KEY, |key| {
                            key.put(super::DATA_VALUE, &[192, 0, 2, 1]);
                        })
                        .put(super::ELEMENT_FLAGS, &[0, 1]);
                });
            });
        assert!(Elements::read(&writer.bytes().expect("written")).is_err());
    }
}
