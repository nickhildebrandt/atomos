// SPDX-License-Identifier: Apache-2.0

//! The network's encrypted DNS resolvers, as `DHCPv4`'s option 162 names
//! them (RFC 9463 section 5.1): one instance or more, each after its two
//! bytes of length -- its priority, the name its certificate is
//! authenticated by (the ADN) after its length byte, uncompressed in DNS's
//! wire form (RFC 8415 section 10), and then, unless the instance names its
//! resolver alone (ADN-only mode, section 3.1.6), the addresses it is
//! reached at after their length byte and its service parameters, the
//! rest of the instance.
//!
//! An option longer than 255 bytes is split and joined by RFC 3396
//! (`crate::message`), so the reader is handed it whole. The service
//! parameters are read and written by `atomos-dns`'s one reader and writer
//! of them ([`atomos_dns::svcb`], decision 0271), and the name by its one
//! reader of a name. An option that breaks a rule is refused whole, as
//! section 5.2 tells a client to discard it: the checks of section 3.1.8 --
//! a name, and where more follows it, one address or more and parameters
//! without `ipv4hint` or `ipv6hint` -- and the root refused as a name,
//! which no certificate is for.
//!
//! What a client then does with what is read is the lease's business: it
//! leaves out multicast and loopback addresses (section 5.2), and an
//! instance whose parameters name no protocol it speaks -- `alpn` is a
//! SHOULD of the server's, not a MUST, so the reader takes an instance
//! without it.

use std::fmt;
use std::net::Ipv4Addr;

use atomos_dns::name::{self, Name};
use atomos_dns::svcb::{self, Params};

atomos_error::error! {
    /// Why bytes are no option 162, and where they break which rule.
    #[error("{fault} at byte {at}")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Error {
        /// Where, from the joined option's first byte.
        pub at: usize,
        /// What.
        pub fault: Fault,
    }
}

impl Error {
    /// `fault`, found at `at`.
    #[must_use]
    pub const fn new(at: usize, fault: Fault) -> Self {
        Self { at, fault }
    }
}

atomos_error::error! {
    /// A rule of option 162 broken, by bytes read or by an instance made.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Fault {
        /// No instance at all: the option holds one or more (section 5.1).
        #[error("no instance")]
        Empty,
        /// An instance whose two bytes of length, or the data they say, run
        /// past the option's end.
        #[error("an instance that runs past the option's end")]
        InstancePastEnd,
        /// A field that runs past the end its instance's length says.
        #[error("a field that runs past its instance's end")]
        FieldPastInstance,
        /// A name of no bytes, or the root: no name to authenticate the
        /// resolver by (section 3.1.8).
        #[error("no authentication domain name")]
        NoName,
        /// A name that breaks DNS's rules: a label past its length, a label of
        /// a type DNS reserves, no root at its end, more than 255 bytes.
        #[error("an authentication domain name that is no DNS name")]
        Name(#[source] atomos_dns::Error),
        /// A name with a compression pointer, which RFC 8415 section 10 does
        /// not allow.
        #[error("a compressed authentication domain name")]
        NameCompressed,
        /// A name that ends before the length said of it.
        #[error("an authentication domain name that does not fill its length")]
        NameNotFilled,
        /// Addresses of no bytes where more than a name is given: an instance
        /// that is not ADN-only names an address or more (section 3.1.8).
        #[error("no address")]
        NoAddress,
        /// Addresses whose length is no multiple of four (section 5.1).
        #[error("addresses whose length is no multiple of four")]
        AddressLength,
        /// Service parameters that break a rule of RFC 9460 section 2.2.
        #[error("service parameters that are none")]
        Parameters(#[source] atomos_dns::Error),
        /// `ipv4hint` or `ipv6hint` among the service parameters, which the
        /// instance's addresses supersede (section 3.1.8).
        #[error("an address hint among the service parameters")]
        AddressHint,
        /// An instance, or its addresses, longer than their lengths can say:
        /// more than 63 addresses, or more than 65,535 bytes in all.
        #[error("an instance longer than its length can say")]
        TooLong,
    }
}

/// One encrypted resolver: its priority, its name, and how it is reached
/// -- unless it is named alone, by addresses and service parameters.
#[derive(Clone, PartialEq, Eq)]
pub struct Instance {
    priority: u16,
    name: Name,
    endpoint: Option<Endpoint>,
    wire: Vec<u8>,
}

/// Where an instance that is not ADN-only is reached, and how.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Endpoint {
    addresses: Vec<Ipv4Addr>,
    parameters: Params,
}

impl Instance {
    /// The resolver named `name` alone, of `priority` (ADN-only mode,
    /// section 3.1.6): the client asks DNS for its service binding.
    ///
    /// # Errors
    ///
    /// [`Fault::NoName`] where `name` is the root.
    pub fn name_only(priority: u16, name: Name) -> Result<Self, Fault> {
        Self::made(priority, name, None)
    }

    /// The resolver named `name`, of `priority`, reached at `addresses`
    /// with `parameters`.
    ///
    /// # Errors
    ///
    /// [`Fault::NoName`] where `name` is the root, [`Fault::NoAddress`]
    /// where `addresses` is empty, [`Fault::AddressHint`] where
    /// `parameters` hold `ipv4hint` or `ipv6hint`, and [`Fault::TooLong`]
    /// for more than 63 addresses or an instance of more than 65,535
    /// bytes.
    pub fn new(
        priority: u16,
        name: Name,
        addresses: Vec<Ipv4Addr>,
        parameters: Params,
    ) -> Result<Self, Fault> {
        if addresses.is_empty() {
            return Err(Fault::NoAddress);
        }
        if has_hint(&parameters) {
            return Err(Fault::AddressHint);
        }
        Self::made(
            priority,
            name,
            Some(Endpoint {
                addresses,
                parameters,
            }),
        )
    }

    /// The instance of these parts, written.
    fn made(priority: u16, name: Name, endpoint: Option<Endpoint>) -> Result<Self, Fault> {
        if name.is_root() {
            return Err(Fault::NoName);
        }
        let mut data = priority.to_be_bytes().to_vec();
        data.push(u8::try_from(name.wire_length()).map_err(|_| Fault::TooLong)?);
        data.extend_from_slice(name.wire());
        if let Some(endpoint) = &endpoint {
            let length = endpoint.addresses.len() * 4;
            data.push(u8::try_from(length).map_err(|_| Fault::TooLong)?);
            for address in &endpoint.addresses {
                data.extend_from_slice(&address.octets());
            }
            data.extend_from_slice(endpoint.parameters.wire());
        }
        let length = u16::try_from(data.len()).map_err(|_| Fault::TooLong)?;
        let mut wire = length.to_be_bytes().to_vec();
        wire.extend_from_slice(&data);
        Ok(Self {
            priority,
            name,
            endpoint,
            wire,
        })
    }

    /// Its priority: the lower, the sooner it is tried (RFC 9460 section
    /// 2.4.1).
    #[must_use]
    pub fn priority(&self) -> u16 {
        self.priority
    }

    /// The name its certificate is authenticated by.
    #[must_use]
    pub fn name(&self) -> &Name {
        &self.name
    }

    /// Whether it is named alone, ADN-only.
    #[must_use]
    pub fn is_name_only(&self) -> bool {
        self.endpoint.is_none()
    }

    /// The addresses it is reached at, in their order: none where it is
    /// named alone.
    #[must_use]
    pub fn addresses(&self) -> &[Ipv4Addr] {
        match &self.endpoint {
            Some(endpoint) => &endpoint.addresses,
            None => &[],
        }
    }

    /// Its service parameters: none where it is named alone.
    #[must_use]
    pub fn parameters(&self) -> Option<&Params> {
        self.endpoint.as_ref().map(|endpoint| &endpoint.parameters)
    }
}

/// As its parts, its bytes left out.
impl fmt::Debug for Instance {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Instance")
            .field("priority", &self.priority)
            .field("name", &self.name)
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

/// Whether `parameters` hold an address hint.
fn has_hint(parameters: &Params) -> bool {
    parameters.get(svcb::IPV4_HINT).is_some() || parameters.get(svcb::IPV6_HINT).is_some()
}

/// The instances option 162's joined `value` names, in their order.
///
/// # Errors
///
/// [`Error`] at the byte where the option breaks a rule: no instance, an
/// instance or a field past its end, a name that is the root, no DNS name,
/// compressed or short of its length, no address or addresses of a length
/// no multiple of four where more than a name is given, service parameters
/// that are none ([`Fault::Parameters`], at the byte of the option where
/// they break) or that hold an address hint ([`Fault::AddressHint`], where
/// they begin).
pub fn read(value: &[u8]) -> Result<Vec<Instance>, Error> {
    if value.is_empty() {
        return Err(Error::new(0, Fault::Empty));
    }
    let mut instances = Vec::new();
    let mut at = 0;
    while at < value.len() {
        let length = value
            .get(at..at + 2)
            .ok_or(Error::new(at, Fault::InstancePastEnd))?;
        let end = at + 2 + usize::from(u16::from_be_bytes([length[0], length[1]]));
        let wire = value
            .get(at..end)
            .ok_or(Error::new(at, Fault::InstancePastEnd))?;
        instances.push(instance(wire, at)?);
        at = end;
    }
    Ok(instances)
}

/// The instance `wire` is, its two bytes of length among it, which begins
/// at `start` in the option.
fn instance(wire: &[u8], start: usize) -> Result<Instance, Error> {
    let mut fields = Fields { wire, at: 2, start };
    let priority = u16::from_be_bytes([fields.byte()?, fields.byte()?]);
    let name_length_at = start + fields.at;
    let name_length = usize::from(fields.byte()?);
    let name_at = start + fields.at;
    let name = whole_name(fields.take(name_length)?, name_at)?;
    if name.is_root() {
        return Err(Error::new(name_length_at, Fault::NoName));
    }
    let endpoint = if fields.at == wire.len() {
        None
    } else {
        let addresses_at = start + fields.at;
        let length = usize::from(fields.byte()?);
        if length == 0 {
            return Err(Error::new(addresses_at, Fault::NoAddress));
        }
        let addresses = fields.take(length)?;
        let (addresses, []) = addresses.as_chunks::<4>() else {
            return Err(Error::new(addresses_at, Fault::AddressLength));
        };
        let parameters_at = start + fields.at;
        let parameters = svcb::read(&wire[fields.at..])
            .map_err(|error| Error::new(parameters_at + error.at, Fault::Parameters(error)))?;
        if has_hint(&parameters) {
            return Err(Error::new(parameters_at, Fault::AddressHint));
        }
        Some(Endpoint {
            addresses: addresses
                .iter()
                .map(|octets| Ipv4Addr::from(*octets))
                .collect(),
            parameters,
        })
    };
    Ok(Instance {
        priority,
        name,
        endpoint,
        wire: wire.to_vec(),
    })
}

/// The name `field` is, all of it and uncompressed, which begins at `at` in
/// the option.
fn whole_name(field: &[u8], at: usize) -> Result<Name, Error> {
    if field.is_empty() {
        // Its length byte, just before it.
        return Err(Error::new(at - 1, Fault::NoName));
    }
    // Names begin at the field's first byte and so does this one: a pointer
    // can point before neither, and is refused as one.
    let (name, after) = name::read(field, 0, 0).map_err(|error| match error.fault {
        atomos_dns::Fault::PointerNotBackward | atomos_dns::Fault::PointerCutShort => {
            Error::new(at + error.at, Fault::NameCompressed)
        }
        _ => Error::new(at + error.at, Fault::Name(error)),
    })?;
    if after != field.len() {
        return Err(Error::new(at + after, Fault::NameNotFilled));
    }
    Ok(name)
}

/// The place in one instance being read.
struct Fields<'a> {
    wire: &'a [u8],
    at: usize,
    start: usize,
}

impl<'a> Fields<'a> {
    /// The next `count` bytes.
    fn take(&mut self, count: usize) -> Result<&'a [u8], Error> {
        let taken = self
            .wire
            .get(self.at..self.at + count)
            .ok_or(Error::new(self.start + self.at, Fault::FieldPastInstance))?;
        self.at += count;
        Ok(taken)
    }

    /// The next byte.
    fn byte(&mut self) -> Result<u8, Error> {
        self.take(1).map(|taken| taken[0])
    }
}

/// `instances` as option 162 carries them, in their order: to be split by
/// RFC 3396 where longer than 255 bytes.
#[must_use]
pub fn bytes(instances: &[Instance]) -> Vec<u8> {
    instances
        .iter()
        .flat_map(|instance| &instance.wire)
        .copied()
        .collect()
}
