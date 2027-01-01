// SPDX-License-Identifier: Apache-2.0

//! The network a server hands addresses out on, as the plan declares it:
//! the server's own address and card, the range, and what every client is
//! told -- checked once, as the server is made, so that the state machine
//! never meets a range outside its subnet or an option it cannot write.

use std::net::Ipv4Addr;
use std::time::Duration;

use crate::dnr;
use crate::message::HardwareAddress;
use crate::name::DomainName;
use crate::option;

/// How long a lease of a router's network lasts: twelve hours, long enough
/// that a laptop keeps its address across a lunch break, short enough that
/// a renumbering is over within a working day -- what Kea was told before
/// (M5.4). Not a field of the configuration: there is no answer a person
/// would look up. The test daemon's network of one address leases for a
/// minute ([`Declared::lease`]).
pub const LEASE: Duration = Duration::from_hours(12);

/// How long a lease lasts while the server serves from memory, its kept
/// place away (decision 0292; simpler-r24-2): ten minutes, so that a client
/// whose address the kept leases give to another once they are back is
/// told so at its next renewal, five minutes later at most.
pub const MEMORY_LEASE: Duration = Duration::from_mins(10);

/// The most leases a network holds at once (decision 0136, REQ-NET-308):
/// a client past them is not offered an address, and the exhaustion is
/// said.
pub const MOST_LEASES: usize = 4096;

/// The shortest prefix a served network has: a range is walked address by
/// address, and a network wider than a `/16` is no network one router
/// hands addresses out on.
pub const SHORTEST_PREFIX: u8 = 16;

/// The longest: a `/30`, whose two host addresses are the server's and one
/// client's.
pub const LONGEST_PREFIX: u8 = 30;

/// The share of a range kept back as its reserve, which the server hands
/// out only while it serves from memory (decision 0292): one eighth,
/// rounded down -- the reserve of a range of fewer than eight addresses is
/// none, and a server serving such a range from memory serves only the
/// clients asking for their own address again.
pub const RESERVE_SHARE: u32 = 8;

/// What a network declares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declared {
    /// The server's own address on the network: its identifier, and the
    /// router, the resolver and the clock every client is told.
    pub own: Ipv4Addr,
    /// The length of the network's prefix.
    pub prefix: u8,
    /// The card the network is served on, whose address the server's probes
    /// are sent from.
    pub hardware: HardwareAddress,
    /// The first address handed out.
    pub first: Ipv4Addr,
    /// The last, the first's or after it.
    pub last: Ipv4Addr,
    /// How long a lease lasts: [`LEASE`] on a router.
    pub lease: Duration,
    /// What every client is told beside its address.
    pub told: Told,
}

/// What every client of the network is told beside its address, its
/// router and its clock -- which are the server's own address.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Told {
    /// Whom to ask names (option 6); the server's own address where none
    /// are given.
    pub name_servers: Vec<Ipv4Addr>,
    /// The domain names on the network are under (option 15), where it has
    /// one.
    pub domain: Option<DomainName>,
    /// The network's encrypted resolvers (option 162, RFC 9463): handed only
    /// where the network's resolver is atomos's and serves DNS over TLS,
    /// as the plan derives it, and only to a client that asks for them --
    /// never beside name servers the network names, whose clients are
    /// pointed elsewhere ([`Refusal::EncryptedBesideNamed`]).
    pub encrypted_resolvers: Vec<dnr::Instance>,
}

atomos_error::error! {
    /// Why a declared network cannot be served.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Refusal {
        /// A prefix shorter than [`SHORTEST_PREFIX`] or longer than
        /// [`LONGEST_PREFIX`].
        #[error(
            "a prefix of {0} bits, where a served network's is {SHORTEST_PREFIX} to {LONGEST_PREFIX}"
        )]
        Prefix(u8),
        /// The server's own address is the network's, its broadcast address,
        /// or no unicast address.
        #[error("the server's own address {0} is no host's address of its network")]
        Own(Ipv4Addr),
        /// The range runs backwards.
        #[error("the range runs backwards, from {first} to {last}")]
        Backwards {
            /// Its first address.
            first: Ipv4Addr,
            /// Its last.
            last: Ipv4Addr,
        },
        /// An address of the range is outside the network, or its network's or
        /// broadcast address.
        #[error("the range's address {0} is no host's address of the server's network")]
        Outside(Ipv4Addr),
        /// The range holds the server's own address.
        #[error("the range holds the server's own address {0}")]
        HoldsOwn(Ipv4Addr),
        /// A name server is no unicast address.
        #[error("the name server {0} is no unicast address")]
        NameServer(Ipv4Addr),
        /// More name servers than a client takes (`crate::lease::MOST`).
        #[error("{0} name servers, more than a client takes")]
        NameServers(usize),
        /// Encrypted resolvers beside name servers the network names: a client
        /// pointed at the site's resolvers is not told to use the router's.
        #[error("encrypted resolvers beside the name servers the network names")]
        EncryptedBesideNamed,
        /// A lease shorter than a client holds one (`crate::lease::SHORTEST`),
        /// or longer than its option says.
        #[error(
            "a lease of {0:?}, where a client holds one 20 s at least and an option says 136 years at most"
        )]
        Lease(Duration),
    }
}

/// The addresses of a range: `first` to `last`, both counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Range {
    /// Its first address, as 32 bits.
    first: u32,
    /// How many it has, one at least.
    size: u32,
}

impl Range {
    /// The range of `size` addresses from `first`.
    const fn of(first: u32, size: u32) -> Self {
        Self { first, size }
    }

    /// How many addresses it has.
    #[must_use]
    pub fn size(self) -> u32 {
        self.size
    }

    /// Whether it holds `address`.
    #[must_use]
    pub fn holds(self, address: Ipv4Addr) -> bool {
        u32::from(address).wrapping_sub(self.first) < self.size
    }

    /// Its address `offset` places after its first, counted round.
    #[must_use]
    pub fn at(self, offset: u32) -> Ipv4Addr {
        Ipv4Addr::from(self.first + offset % self.size)
    }

    /// Whether it has no address: a reserve of a short range.
    #[must_use]
    pub fn is_empty(self) -> bool {
        self.size == 0
    }
}

/// A network as the server serves it: checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Network {
    own: Ipv4Addr,
    prefix: u8,
    hardware: HardwareAddress,
    lease: Duration,
    /// The part of the range normal allocation hands out.
    normal: Range,
    /// The part it never does: what a server serving from memory hands a
    /// new client.
    reserve: Range,
    /// The options every lease and every answer to an inform carries, in
    /// order.
    told: Vec<(u8, Vec<u8>)>,
    /// Option 162's bytes, where the network has encrypted resolvers.
    encrypted: Option<Vec<u8>>,
}

impl Network {
    /// The network `declared` says, checked.
    ///
    /// # Errors
    ///
    /// [`Refusal`]: a prefix out of bounds, an own address or a range
    /// address that is no host's of the network, a range running
    /// backwards or holding the server's own address, a name server that
    /// is no unicast address or more of them than a client takes.
    pub fn new(declared: Declared) -> Result<Self, Refusal> {
        let Declared {
            own,
            prefix,
            hardware,
            first,
            last,
            lease,
            told,
        } = declared;
        if lease < crate::lease::SHORTEST || u32::try_from(lease.as_secs()).is_err() {
            return Err(Refusal::Lease(lease));
        }
        if !(SHORTEST_PREFIX..=LONGEST_PREFIX).contains(&prefix) {
            return Err(Refusal::Prefix(prefix));
        }
        let host = |address: Ipv4Addr| {
            let mask = atomos_ip_address::ipv4_mask(prefix);
            let bits = u32::from(address);
            let host = bits & !mask;
            (bits & mask) == (u32::from(own) & mask) && host != 0 && host != !mask
        };
        if !host(own) || !crate::lease::is_unicast(own) {
            return Err(Refusal::Own(own));
        }
        for address in [first, last] {
            if !host(address) {
                return Err(Refusal::Outside(address));
            }
        }
        let (start, end) = (u32::from(first), u32::from(last));
        if start > end {
            return Err(Refusal::Backwards { first, last });
        }
        if (start..=end).contains(&u32::from(own)) {
            return Err(Refusal::HoldsOwn(own));
        }
        let size = end - start + 1;
        let reserved = size / RESERVE_SHARE;
        if !told.name_servers.is_empty() && !told.encrypted_resolvers.is_empty() {
            return Err(Refusal::EncryptedBesideNamed);
        }
        let name_servers = if told.name_servers.is_empty() {
            vec![own]
        } else {
            told.name_servers.clone()
        };
        if let Some(server) = name_servers
            .iter()
            .find(|server| !crate::lease::is_unicast(**server))
        {
            return Err(Refusal::NameServer(*server));
        }
        if name_servers.len() > crate::lease::MOST {
            return Err(Refusal::NameServers(name_servers.len()));
        }
        let mut options = vec![
            (option::SUBNET_MASK, option::mask(prefix).to_vec()),
            (option::ROUTER, own.octets().to_vec()),
            (
                option::DOMAIN_NAME_SERVER,
                name_servers.iter().flat_map(Ipv4Addr::octets).collect(),
            ),
        ];
        if let Some(domain) = &told.domain {
            options.push((option::DOMAIN_NAME, domain.to_string().into_bytes()));
        }
        // Where there is DHCP there is time: the clock is the router.
        options.push((option::NTP_SERVERS, own.octets().to_vec()));
        let encrypted =
            (!told.encrypted_resolvers.is_empty()).then(|| dnr::bytes(&told.encrypted_resolvers));
        Ok(Self {
            own,
            prefix,
            hardware,
            lease,
            normal: Range::of(start, size - reserved),
            reserve: Range::of(start + (size - reserved), reserved),
            told: options,
            encrypted,
        })
    }

    /// The server's own address.
    #[must_use]
    pub fn own(&self) -> Ipv4Addr {
        self.own
    }

    /// How long a lease lasts.
    #[must_use]
    pub fn lease(&self) -> Duration {
        self.lease
    }

    /// The card it serves on.
    #[must_use]
    pub fn hardware(&self) -> HardwareAddress {
        self.hardware
    }

    /// The part of the range normal allocation hands out.
    #[must_use]
    pub fn normal(&self) -> Range {
        self.normal
    }

    /// The reserve part, handed out only from memory.
    #[must_use]
    pub fn reserve(&self) -> Range {
        self.reserve
    }

    /// Whether `address` is in the range, either part.
    #[must_use]
    pub fn in_range(&self, address: Ipv4Addr) -> bool {
        self.normal.holds(address) || self.reserve.holds(address)
    }

    /// Whether `address` is on the network.
    #[must_use]
    pub fn on_network(&self, address: Ipv4Addr) -> bool {
        let mask = atomos_ip_address::ipv4_mask(self.prefix);
        u32::from(address) & mask == u32::from(self.own) & mask
    }

    /// The options every lease carries, in order.
    pub(crate) fn told(&self) -> &[(u8, Vec<u8>)] {
        &self.told
    }

    /// Option 162's bytes, where the network has encrypted resolvers.
    pub(crate) fn encrypted(&self) -> Option<&[u8]> {
        self.encrypted.as_deref()
    }
}
