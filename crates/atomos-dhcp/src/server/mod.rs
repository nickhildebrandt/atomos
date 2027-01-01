// SPDX-License-Identifier: Apache-2.0

//! The `DHCPv4` server of one network atomos hands addresses out on (RFC
//! 2131, section 4.3; roadmap M21.41, decision 0292), in place of Kea: a
//! state machine that decides and does nothing, as the client is. The
//! network's engine hands it what a client sent, what the link said in ARP,
//! the time on the boot and the wall clock, and its randomness, and does
//! what it answers -- sends a reply, keeps a record, sends a probe, tells
//! the Network Manager's model of a lease, says something in the journal --
//! and after each step wakes it when it asks ([`Server::wake`]).
//!
//! ## What it does that Kea did not
//!
//! - **It probes before it offers** an address no record of its own vouches
//!   for (RFC 2131, section 2.2 and 3.1, step 2): RFC 5227's probe on the
//!   link ([`crate::acd::Probe`], the one prober, which the client's
//!   conflict detection sends too), never ICMP's echo, which a host's
//!   firewall drops where it answers ARP. A server that lost its leases --
//!   its kept place away, a machine without a pool, a restart after the
//!   wall clock stepped -- hands no address a card still answers for. An
//!   address another card answers for is held for a lease's time, said
//!   once, and another is offered. There is no switch to turn
//!   it off: the default is the protective one.
//! - **It judges a release or a decline of a lease by the link**: anybody
//!   learns a lease's card, identifier and address from the server's own
//!   broadcasts, so a release ends a lease only where a probe finds nobody
//!   answering for its address, and a decline answered for by the client's
//!   own card alone is ignored and said. A card holds
//!   [`MOST_PER_CARD`] leases that last at most, whatever identifiers it
//!   sends.
//! - **It keeps a lease before it acknowledges it** ([`Output::Keep`]): the
//!   reply is handed to the engine with the record and leaves only once the
//!   record is kept.
//! - **It serves from memory where its kept place is away** -- the pool's
//!   import failed --, told so by the engine, never by a timer of its own:
//!   new clients from the reserve part of the range alone, which normal
//!   allocation never hands out, each address probed first; a client asking
//!   for its own address again answered after a probe -- acknowledged where
//!   it answered for the address itself, as a client renewing does, and
//!   refused where nobody did, since only the kept place knows whether the
//!   address is a lease of a client away; leases of ten minutes. When the
//!   place is back its records are merged ([`Input::Kept`]): an unexpired kept lease wins where both name an
//!   address, and the client taken in from memory there is refused at its
//!   next renewal -- until then the kept lease's client is answered only
//!   once a probe finds the other no longer answering for the address.
//! - **Allocation is deterministic**: a new client is offered the first
//!   free address from a place in the range drawn from its key alone
//!   ([`ClientKey`]), so that a client returning after its lease ran out,
//!   or after the server lost its leases, finds its old address again where
//!   nobody took it. Exhaustion is said, once until an address frees.
//! - **One server per network, the network's authority**: a request for
//!   an address that is not the client's here is refused at once (Kea's
//!   `authoritative`), the refusal saying why in its Message option. A
//!   request in INIT-REBOOT is judged by its network first: an address of
//!   another network is refused whatever the server's record of the
//!   client, and only a client without a record on the right network is
//!   not answered (RFC 2131, section 4.3.2).
//!
//! What it never does: answer a relay (`giaddr`, RFC 3046 -- no decision
//! asks for relays), send FORCERENEW (RFC 3203, which atomos's client
//! refuses), or hand a client anything the network did not declare.
//!
//! ## Its clocks
//!
//! Every time it judges by is the boot clock ([`Now::boot`]), which no
//! step of the wall clock moves: a lease ends when the boot clock says,
//! and a wall clock set back or forward while the server runs changes
//! nothing it decides. The wall clock ([`Now::wall`]) is only written:
//! into what it keeps and what the model is told, where a lease must
//! outlive the boot. Read back at a start, a kept lease's end is the wall
//! clock's, which may have stepped while the server was away: a kept lease
//! that lasts keeps its address its client's, but vouches for it to nobody
//! else -- once it has ended by the boot clock, the address is probed
//! before another client is offered it, as an address no record names is.
//! A kept lease of the reserve vouches for its address to its own client
//! neither: a server serving from memory since hands the reserve out
//! without a record.

pub mod kept;
pub mod network;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::Ipv4Addr;
use std::time::Duration;

use atomos_packet::arp::Packet;

use crate::Randomness;
use crate::acd::{Probe, Probed};
use crate::message::{HardwareAddress, Kind, Message, Op};
use crate::option;
use kept::{HostName, Record};
use network::Network;

/// How long an offered address waits for its client's request before it
/// may be offered to another: ten seconds, longer than a client gathers
/// offers for, short enough that a flood of discoveries holds no range
/// for long (RFC 2131, section 4.3.1, leaves it to the server).
pub const OFFER_HOLD: Duration = Duration::from_secs(10);

/// The most probes under way at once, for what clients ask and for the
/// releases and declines of leases alike: a client past them is answered
/// once one ends, when it asks again; a release or a decline of a lease
/// past them is not acted on -- the lease runs to its end, and its client
/// declines again.
pub const MOST_PROBES: usize = 32;

/// The most leases that last at once a card holds, whatever identifiers
/// it sends: a machine that boots over the network and then its system
/// takes two. A card a flood had leased takes no more with a new
/// identifier, or none.
pub const MOST_PER_CARD: usize = 2;

/// The time on the server's two clocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Now {
    /// The boot clock (`CLOCK_BOOTTIME`), which every decision is made by.
    pub boot: Duration,
    /// The wall clock since 1970, which only what is kept and told is
    /// written in.
    pub wall: Duration,
}

impl Now {
    /// The wall clock's seconds, `after` from now.
    fn wall_after(self, after: Duration) -> u64 {
        self.wall.saturating_add(after).as_secs()
    }

    /// The time on the boot clock the wall clock's `expires` is at, read
    /// now: now itself where it has passed, and the boot clock's end where
    /// it lies past it.
    fn boot_at(self, expires: u64) -> Duration {
        self.boot.saturating_add(Duration::from_secs(
            expires.saturating_sub(self.wall.as_secs()),
        ))
    }
}

/// Who a client is (RFC 2131, section 4.2): its identifier (option 61,
/// RFC 2132 section 9.14) where it sends one, otherwise its card's type
/// and address as that option would write them -- one to 255 bytes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClientKey(Vec<u8>);

impl ClientKey {
    /// The key of `bytes`, where they are one to 255 bytes.
    #[must_use]
    pub fn of(bytes: &[u8]) -> Option<Self> {
        (1..=255)
            .contains(&bytes.len())
            .then(|| Self(bytes.to_vec()))
    }

    /// The key of the client that sent `message`, where its identifier is
    /// one.
    #[must_use]
    pub fn of_message(message: &Message) -> Option<Self> {
        if let Some(identifier) = message.options.client_identifier() {
            return Self::of(identifier);
        }
        let mut bytes = vec![1];
        bytes.extend_from_slice(&message.hardware.0);
        Some(Self(bytes))
    }

    /// Its bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }

    /// Where in a range of `size` addresses its first choice is: the
    /// workspace's one FNV-1a of its bytes (atomos-checksum's, 64 bits),
    /// reduced to the range -- the same on every machine and every build.
    /// A range holds fewer than 2^16 addresses, so the remainder of 64
    /// bits favours no place by more than 2^-48.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a remainder below `size`, a u32"
    )]
    fn place(&self, size: u32) -> u32 {
        let hash = atomos_checksum::fnv::hash(&self.0, atomos_checksum::fnv::START);
        (hash % u64::from(size.max(1))) as u32
    }
}

/// How the server keeps its leases as it starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Keeping {
    /// In its kept place: what it holds, in the order it was kept -- none,
    /// on a machine without a pool, whose place is the writable layer.
    Kept(Vec<Record>),
    /// From memory: the kept place is away, its pool not imported.
    Memory,
}

/// What the server is told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input {
    /// A client's message was heard on the link.
    Received(Message),
    /// An ARP packet was heard on the link.
    Heard(Packet),
    /// The time it asked to be woken at came.
    Woken,
    /// The kept place is back, holding these records in the order they
    /// were kept: what a server serving from memory merges.
    Kept(Vec<Record>),
}

/// Where a reply goes (RFC 2131, section 4.1, `giaddr` always nought).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Destination {
    /// The card it is sent to, the broadcast address for every card.
    pub hardware: HardwareAddress,
    /// The address it is sent to.
    pub address: Ipv4Addr,
}

/// A reply and where it goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    /// The message.
    pub message: Message,
    /// Where.
    pub to: Destination,
}

/// A lease the Network Manager's model is told of (decision 0136's served
/// lease).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Served {
    /// The address.
    pub address: Ipv4Addr,
    /// The client's card.
    pub hardware: HardwareAddress,
    /// The host name it asked to be known by, as kept.
    pub host_name: Option<HostName>,
    /// When it ends, in seconds since 1970.
    pub expires: u64,
}

/// What the server has to say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// It serves from memory: its kept place is away.
    FromMemory,
    /// Its kept place is back and merged; `taken_back` clients taken in
    /// from memory hold an address a kept lease gives another.
    Merged {
        /// How many.
        taken_back: usize,
    },
    /// No address is left to offer a new client: said once until one is.
    Exhausted,
    /// A probe found the address answered for by another card: held.
    Answered {
        /// The address.
        address: Ipv4Addr,
        /// The card that answered.
        by: HardwareAddress,
    },
    /// A release named a lease whose address a card still answered for:
    /// the lease kept to its end. Said once an address.
    ReleasedButAnswered {
        /// The address.
        address: Ipv4Addr,
    },
    /// A decline named a lease whose address only the lease's own card
    /// answered for: the lease kept, the decline ignored. Said once an
    /// address.
    DeclinedButAnswered {
        /// The address.
        address: Ipv4Addr,
    },
    /// A client declined the address: held.
    Declined {
        /// The address.
        address: Ipv4Addr,
        /// The client's card.
        by: HardwareAddress,
    },
    /// A message came through a relay, which the server does not answer:
    /// said once.
    Relayed {
        /// The relay's address.
        relay: Ipv4Addr,
    },
}

/// What the server asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    /// Send this reply.
    Send(Reply),
    /// Keep this record in the kept place, its data synced, and only then
    /// send the reply, where there is one: an acknowledgement never leaves
    /// before its lease is kept.
    Keep {
        /// The record.
        record: Record,
        /// The reply it makes true.
        then: Option<Reply>,
    },
    /// Send this ARP packet on the link: a probe.
    Arp(Packet),
    /// A lease began, or was renewed: the model's served lease.
    Leased(Served),
    /// A lease ended -- its time ran out, its client released or declined
    /// it, or the kept leases give its address to another.
    Ended(Ipv4Addr),
    /// Say this in the journal.
    Said(Event),
}

/// A lease the server holds, by its address.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Binding {
    client: ClientKey,
    hardware: HardwareAddress,
    host_name: Option<HostName>,
    /// When it ends, on the boot clock.
    ends: Duration,
    /// The same, on the wall clock: what is kept and told.
    expires: u64,
    /// Whether the model was told of it and not yet of its end.
    live: bool,
    /// Whether it vouches for its address to its own client: one granted
    /// since the start, or kept of the normal part -- never a kept one of
    /// the reserve, which a server serving from memory since may have given
    /// another client without a record.
    proven: bool,
}

/// An address offered and waiting for its client's request.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Offer {
    client: ClientKey,
    ends: Duration,
}

/// An address held: by the card that holds it -- answered for it when it
/// was probed, or had it taken back -- which may ask for it; or declined,
/// nobody's to ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Held {
    by: HardwareAddress,
    ends: Duration,
    declined: bool,
}

/// A probe under way, and the message waiting for its outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Probing {
    probe: Probe,
    client: ClientKey,
    asked: Message,
    why: Why,
}

/// What a probe asks of the link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Why {
    /// Whether the address may be given to the client asking: its message
    /// handled again with the answer.
    Asked,
    /// Whether the lease the client released is let go: a forged release
    /// names a lease whose card answers for it still.
    Released,
    /// Whether the address the client declined is held by another card:
    /// a forged decline names a lease only its own card answers for.
    Declined,
}

/// Why a request is refused (RFC 2131, section 4.3.2): each kind of
/// refusal said to the client in the refusal's Message option (Table 3),
/// in one short line of ASCII.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Nak {
    /// The address is of another network.
    OffNetwork,
    /// The address is on the network but not one the server hands this
    /// client: outside the range, or of the reserve, which a server keeping
    /// its leases hands no new client.
    OutsideRange,
    /// As many leases last as a network holds, and the client holds no
    /// lease of the address.
    NoneLeft,
    /// Another client's lease, offer or probe has the address, or a card
    /// holds it, or it was declined.
    InUse,
    /// The client's card holds as many leases as a card may
    /// ([`MOST_PER_CARD`]), and the client does not answer for the address
    /// itself.
    CardFull,
    /// The server serves from memory and cannot tell whether the address is
    /// a kept lease's whose client is away.
    RecordsAway,
}

/// What the refusal's Message option says.
impl fmt::Display for Nak {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::OffNetwork => "requested address is not on this network",
            Self::OutsideRange => "requested address is not leased by this server",
            Self::NoneLeft => "no address is left to lease",
            Self::InUse => "requested address is in use",
            Self::CardFull => "this card holds as many leases as it may",
            Self::RecordsAway => "lease records unavailable; discover again",
        })
    }
}

/// An address a probe found unanswered, vouched for one client a while.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Cleared {
    client: ClientKey,
    ends: Duration,
    /// Whether the client itself answered for it: it holds it.
    itself: bool,
}

/// An address a kept lease took back from a client served from memory,
/// which may hold it until its next renewal is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Taken {
    /// The card of the client it was taken from.
    from: HardwareAddress,
    /// When that client's lease from memory ends.
    ends: Duration,
}

/// The server of one network.
#[derive(Debug, Clone)]
pub struct Server {
    network: Network,
    /// Whether it serves from memory.
    memory: bool,
    bindings: BTreeMap<Ipv4Addr, Binding>,
    offers: BTreeMap<Ipv4Addr, Offer>,
    held: BTreeMap<Ipv4Addr, Held>,
    probes: BTreeMap<Ipv4Addr, Probing>,
    cleared: BTreeMap<Ipv4Addr, Cleared>,
    taken: BTreeMap<Ipv4Addr, Taken>,
    /// The addresses a record of its own vouches for: every one it kept
    /// since its start, by the boot clock.
    vouched: BTreeSet<Ipv4Addr>,
    /// The addresses whose holding was said.
    said: BTreeSet<Ipv4Addr>,
    /// The addresses whose lease was said kept against a release or a
    /// decline.
    kept_said: BTreeSet<Ipv4Addr>,
    /// Whether exhaustion was said and no address offered since.
    exhausted: bool,
    /// Whether a relay's message was said.
    relayed: bool,
    /// When it is to be woken.
    wake: Option<Duration>,
}

impl Server {
    /// The server of `network`, keeping its leases as `keeping` says,
    /// started at `now`; and what it asks at once -- the model told of every
    /// kept lease that lasts, the journal of serving from memory.
    #[must_use]
    pub fn start(network: Network, keeping: Keeping, now: Now) -> (Self, Vec<Output>) {
        let mut server = Self {
            network,
            memory: false,
            bindings: BTreeMap::new(),
            offers: BTreeMap::new(),
            held: BTreeMap::new(),
            probes: BTreeMap::new(),
            cleared: BTreeMap::new(),
            taken: BTreeMap::new(),
            vouched: BTreeSet::new(),
            said: BTreeSet::new(),
            kept_said: BTreeSet::new(),
            exhausted: false,
            relayed: false,
            wake: None,
        };
        let mut out = Vec::new();
        match keeping {
            Keeping::Kept(records) => server.taken_in(kept::fold(records), now, &mut out),
            Keeping::Memory => {
                server.memory = true;
                out.push(Output::Said(Event::FromMemory));
            }
        }
        server.rewake(now);
        (server, out)
    }

    /// When it is to be woken, on the boot clock -- [`Input::Woken`] then --
    /// where anything is due: read after each step, as each may change it.
    #[must_use]
    pub fn wake(&self) -> Option<Duration> {
        self.wake
    }

    /// Whether it serves from memory.
    #[must_use]
    pub fn serves_from_memory(&self) -> bool {
        self.memory
    }

    /// What `input` at `now` asks, `random` drawing the probes' times.
    pub fn step(&mut self, now: Now, input: Input, random: &mut dyn Randomness) -> Vec<Output> {
        let mut out = Vec::new();
        match input {
            Input::Received(message) => self.received(now, message, random, &mut out),
            Input::Heard(packet) => self.heard(now, &packet, random, &mut out),
            Input::Woken => self.woken(now, random, &mut out),
            Input::Kept(records) => self.merged(now, records, &mut out),
        }
        self.rewake(now);
        out
    }

    /// The kept records `known` taken in as the server's own: a lease bound,
    /// and told where it lasts; a hold that lasts held.
    fn taken_in(&mut self, known: Vec<Record>, now: Now, out: &mut Vec<Output>) {
        for record in known {
            let address = record.address();
            // A record of an address the range no longer holds is of a
            // network that is no longer declared so.
            if !self.network.in_range(address) {
                continue;
            }
            let lasts = record.expires() > now.wall.as_secs();
            match record {
                Record::Lease {
                    client,
                    hardware,
                    host_name,
                    expires,
                    ..
                } => {
                    let binding = Binding {
                        client,
                        hardware,
                        host_name,
                        ends: now.boot_at(expires),
                        expires,
                        live: lasts,
                        proven: !self.network.reserve().holds(address),
                    };
                    if lasts {
                        out.push(Output::Leased(served(address, &binding)));
                    }
                    self.bindings.insert(address, binding);
                }
                Record::Held { by, expires, .. } if lasts => {
                    self.held.insert(
                        address,
                        Held {
                            by,
                            ends: now.boot_at(expires),
                            declined: false,
                        },
                    );
                }
                Record::Declined { by, expires, .. } if lasts => {
                    self.held.insert(
                        address,
                        Held {
                            by,
                            ends: now.boot_at(expires),
                            declined: true,
                        },
                    );
                }
                Record::Held { .. } | Record::Declined { .. } => {}
            }
        }
    }

    /// A client's `message`.
    fn received(
        &mut self,
        now: Now,
        message: Message,
        random: &mut dyn Randomness,
        out: &mut Vec<Output>,
    ) {
        if message.op != Op::Request || !is_card(message.hardware) {
            return;
        }
        if !message.relay_address.is_unspecified() {
            if !self.relayed {
                self.relayed = true;
                out.push(Output::Said(Event::Relayed {
                    relay: message.relay_address,
                }));
            }
            return;
        }
        let Some(client) = ClientKey::of_message(&message) else {
            return;
        };
        match message.kind {
            Kind::Discover => self.discovered(now, message, client, random, out),
            Kind::Request => self.requested(now, message, client, random, out),
            Kind::Decline => self.declined(now, message, client, random),
            Kind::Release => self.released(now, message, client, random, out),
            Kind::Inform => self.informed(&message, out),
            Kind::Offer | Kind::Ack | Kind::Nak | Kind::ForceRenew => {}
        }
    }

    /// A discovery (section 4.3.1): an offer of the client's address, or
    /// with Rapid Commit (RFC 4039) the lease at once -- after a probe where
    /// nothing vouches for the address.
    fn discovered(
        &mut self,
        now: Now,
        asked: Message,
        client: ClientKey,
        random: &mut dyn Randomness,
        out: &mut Vec<Output>,
    ) {
        if self.probing_for(&client, &asked) || self.card_full(now, &client, asked.hardware) {
            return;
        }
        let requested = asked.options.requested_address().and_then(Result::ok);
        let Some(address) = self.choice(now, (&client, asked.hardware), requested) else {
            if !self.exhausted {
                self.exhausted = true;
                out.push(Output::Said(Event::Exhausted));
            }
            return;
        };
        self.exhausted = false;
        if self.needs_probe(now, address, &client) {
            self.probe(now, address, (client, asked, Why::Asked), random);
            return;
        }
        if asked.options.rapid_commit() {
            self.grant(now, address, client, &asked, out);
            return;
        }
        self.offers.insert(
            address,
            Offer {
                client,
                ends: now.boot + OFFER_HOLD,
            },
        );
        let reply = self.leased(Kind::Offer, &asked, address, self.lease_time());
        out.push(Output::Send(reply));
    }

    /// A request (section 4.3.2), in whichever of its four states the
    /// client sent it.
    fn requested(
        &mut self,
        now: Now,
        asked: Message,
        client: ClientKey,
        random: &mut dyn Randomness,
        out: &mut Vec<Output>,
    ) {
        let server = asked.options.server_identifier();
        let requested = asked.options.requested_address();
        let address = match (server, requested, asked.client_address.is_unspecified()) {
            // SELECTING: the server it chose, and the address offered.
            (Some(Ok(server)), Some(Ok(address)), true) => {
                if server != self.network.own() {
                    // Another server's offer taken: this one's is free.
                    self.offers.retain(|_, offer| offer.client != client);
                    return;
                }
                address
            }
            // INIT-REBOOT: the address it remembers, judged by its network
            // first (section 4.3.2; decision 0292, point 1, as amended by
            // dhcp-1): one of another network refused, whatever the record
            // -- `giaddr` is nought, the server answering no relay, so the
            // request came from its own network --; on the right network,
            // where the server has no record of the client, unanswered (it
            // MUST remain silent): the client discovers, asking for the
            // address again, and is offered it where a probe finds it free.
            (None, Some(Ok(address)), true) => {
                // Refused at once, before a probe under way for the client
                // takes the request as the one its outcome answers: no
                // probe changes where the address is.
                if !self.network.on_network(address) {
                    out.push(Output::Send(self.refused(&asked, Nak::OffNetwork)));
                    return;
                }
                if !self
                    .bindings
                    .values()
                    .any(|binding| binding.client == client)
                {
                    return;
                }
                address
            }
            // RENEWING, unicast, or REBINDING, broadcast: the address it
            // holds.
            (None, None, false) => asked.client_address,
            // Anything else is no request of the four (Table 4).
            _ => return,
        };
        if self.probing_for(&client, &asked) {
            return;
        }
        if let Some(why) = self.refusal(now, address, (&client, asked.hardware)) {
            out.push(Output::Send(self.refused(&asked, why)));
            return;
        }
        // A card at its most leases is given no other; the address it
        // names and answers for itself, probed for that, is its own already.
        let full = self.card_full(now, &client, asked.hardware);
        let cleared = self
            .cleared
            .get(&address)
            .is_some_and(|cleared| cleared.client == client && cleared.ends > now.boot);
        if self.needs_probe(now, address, &client) || (full && !cleared) {
            self.probe(now, address, (client, asked, Why::Asked), random);
            return;
        }
        if full && !self.answered_itself(now, address, &client) {
            out.push(Output::Send(self.refused(&asked, Nak::CardFull)));
            return;
        }
        if self.memory && !self.memory_gives(now, address, &client) {
            out.push(Output::Send(self.refused(&asked, Nak::RecordsAway)));
            return;
        }
        self.grant(now, address, client, &asked, out);
    }

    /// Whether a server serving from memory may lease `address` to
    /// `client`: an address of the reserve, which no kept lease names; one
    /// the client holds a lease of from memory already; or one the client
    /// answered for itself when it was probed -- the client holds it, as
    /// what it renews or asks for again after a restart of its own. An
    /// address nobody answered for in the normal part may be a kept lease's
    /// whose client is away, which only the kept place knows: refused, the
    /// client offered one of the reserve when it discovers.
    fn memory_gives(&self, now: Now, address: Ipv4Addr, client: &ClientKey) -> bool {
        self.network.reserve().holds(address)
            || self
                .bindings
                .get(&address)
                .is_some_and(|binding| binding.client == *client)
            || self.answered_itself(now, address, client)
    }

    /// Whether `client` answered for `address` itself when it was probed a
    /// moment ago: it holds it.
    fn answered_itself(&self, now: Now, address: Ipv4Addr, client: &ClientKey) -> bool {
        self.cleared.get(&address).is_some_and(|cleared| {
            cleared.itself && cleared.client == *client && cleared.ends > now.boot
        })
    }

    /// A decline (section 4.3.3): the address held for a lease's time, where
    /// it was leased or offered to the client that declines it.
    fn declined(
        &mut self,
        now: Now,
        asked: Message,
        client: ClientKey,
        random: &mut dyn Randomness,
    ) {
        if !self.addressed_here(&asked) {
            return;
        }
        let Some(Ok(address)) = asked.options.requested_address() else {
            return;
        };
        let leased = self
            .bindings
            .get(&address)
            .filter(|binding| binding.client == client);
        let offered = self
            .offers
            .get(&address)
            .is_some_and(|offer| offer.client == client);
        if leased.is_some() || offered {
            // Judged by the link: anybody can send a decline naming a lease
            // or an offer -- one the server's clock ended too, where the
            // wall clock stepped, its client holding it still.
            self.probe(now, address, (client, asked, Why::Declined), random);
        }
    }

    /// The decline of `address` by `by` said, once an address.
    fn said_declined(&mut self, address: Ipv4Addr, by: HardwareAddress, out: &mut Vec<Output>) {
        if self.said.insert(address) {
            out.push(Output::Said(Event::Declined { address, by }));
        }
    }

    /// A release (section 4.3.4): the client's lease ended once a probe a
    /// moment later finds nobody answering for its address -- anybody can
    /// send a release naming a lease, and a client sends its own before it
    /// lets the address go --, its address kept for it as the last it held.
    /// Where as many probes are under way as may be, the lease runs to its
    /// end.
    fn released(
        &mut self,
        now: Now,
        asked: Message,
        client: ClientKey,
        random: &mut dyn Randomness,
        out: &mut Vec<Output>,
    ) {
        if asked.options.server_identifier() != Some(Ok(self.network.own())) {
            return;
        }
        let address = asked.client_address;
        let Some(binding) = self
            .bindings
            .get_mut(&address)
            .filter(|binding| binding.client == client)
        else {
            return;
        };
        if binding.ends > now.boot {
            self.probe(now, address, (client, asked, Why::Released), random);
        } else {
            end(self.memory, now, (address, binding), out);
        }
    }

    /// An inform (section 4.3.5): what every lease carries, without one,
    /// to the address the client holds on the network.
    fn informed(&self, asked: &Message, out: &mut Vec<Output>) {
        let address = asked.client_address;
        if !self.network.on_network(address) || address == self.network.own() {
            return;
        }
        let mut reply = Message::new(Kind::Ack, asked.transaction, asked.hardware);
        reply.client_address = address;
        self.told(&mut reply, asked);
        out.push(Output::Send(Reply {
            message: reply,
            to: Destination {
                hardware: asked.hardware,
                address,
            },
        }));
    }

    /// An ARP packet heard: the end of a probe it answers.
    fn heard(
        &mut self,
        now: Now,
        packet: &Packet,
        random: &mut dyn Randomness,
        out: &mut Vec<Output>,
    ) {
        let (answered, waiting): (BTreeMap<_, _>, BTreeMap<_, _>) =
            std::mem::take(&mut self.probes)
                .into_iter()
                .partition(|(_, probing)| probing.probe.claimant(packet).is_some());
        self.probes = waiting;
        for (address, probing) in answered {
            let by = probing.probe.claimant(packet);
            self.probed(now, (address, probing), by, random, out);
        }
    }

    /// Woken: the probes whose time came sent on or ended, and the leases
    /// that ran out told.
    fn woken(&mut self, now: Now, random: &mut dyn Randomness, out: &mut Vec<Output>) {
        let mut unanswered = BTreeSet::new();
        for (address, probing) in &mut self.probes {
            if probing.probe.wake() <= now.boot {
                match probing.probe.woken(now.boot, random) {
                    Probed::Send(packet, _) => out.push(Output::Arp(packet)),
                    Probed::Unanswered => {
                        unanswered.insert(*address);
                    }
                }
            }
        }
        let (ended, waiting): (BTreeMap<_, _>, BTreeMap<_, _>) = std::mem::take(&mut self.probes)
            .into_iter()
            .partition(|(address, _)| unanswered.contains(address));
        self.probes = waiting;
        for ended in ended {
            self.probed(now, ended, None, random, out);
        }
        for (address, binding) in &mut self.bindings {
            if binding.live && binding.ends <= now.boot {
                binding.live = false;
                out.push(Output::Ended(*address));
            }
        }
    }

    /// The probe of `address` ended, answered for by `by` or by nobody: the
    /// message waiting for it handled again with what it found.
    fn probed(
        &mut self,
        now: Now,
        (address, probing): (Ipv4Addr, Probing),
        by: Option<HardwareAddress>,
        random: &mut dyn Randomness,
        out: &mut Vec<Output>,
    ) {
        let Probing {
            client, asked, why, ..
        } = probing;
        match why {
            Why::Asked => {}
            Why::Released => return self.release_probed(now, (address, &client), by, out),
            Why::Declined => return self.decline_probed(now, (address, asked.hardware), by, out),
        }
        match by {
            // The client a kept lease took the address back from holds it
            // still, until its renewal is refused: the client asking is
            // answered once it no longer does, when it asks again.
            Some(by)
                if self
                    .taken
                    .get(&address)
                    .is_some_and(|taken| taken.from == by && taken.ends > now.boot) =>
            {
                return;
            }
            // The asking client answering for the address it names is the
            // client holding it: no other card does. Its card answering for
            // one it does not name holds it under another identifier.
            Some(by)
                if by != asked.hardware
                    || (asked.client_address != address
                        && asked.options.requested_address() != Some(Ok(address))) =>
            {
                self.hold(now, address, (by, false), out);
                if self.said.insert(address) {
                    out.push(Output::Said(Event::Answered { address, by }));
                }
            }
            Some(_) | None => {
                self.cleared.insert(
                    address,
                    Cleared {
                        client,
                        ends: now.boot + OFFER_HOLD,
                        itself: by.is_some(),
                    },
                );
            }
        }
        self.received(now, asked, random, out);
    }

    /// The probe after a release of `address` by `client` ended: the lease
    /// let go where nobody answered for the address, kept to its end -- and
    /// said once -- where a card did.
    fn release_probed(
        &mut self,
        now: Now,
        (address, client): (Ipv4Addr, &ClientKey),
        by: Option<HardwareAddress>,
        out: &mut Vec<Output>,
    ) {
        let Some(binding) = self
            .bindings
            .get_mut(&address)
            .filter(|binding| binding.client == *client)
        else {
            return;
        };
        if by.is_some() {
            if self.kept_said.insert(address) {
                out.push(Output::Said(Event::ReleasedButAnswered { address }));
            }
            return;
        }
        end(self.memory, now, (address, binding), out);
    }

    /// The probe after a decline of `address`, leased or offered to the
    /// client of the card `hardware`, ended: held where another card
    /// answered for it, or nobody did (RFC 2131, section 4.3.3); the lease
    /// or the offer kept, and the decline said and ignored, where only the
    /// client's own card answered.
    fn decline_probed(
        &mut self,
        now: Now,
        (address, hardware): (Ipv4Addr, HardwareAddress),
        by: Option<HardwareAddress>,
        out: &mut Vec<Output>,
    ) {
        if by == Some(hardware) {
            if self.kept_said.insert(address) {
                out.push(Output::Said(Event::DeclinedButAnswered { address }));
            }
            return;
        }
        self.offers.remove(&address);
        self.hold(now, address, (hardware, true), out);
        self.said_declined(address, hardware, out);
    }

    /// The kept place back: its records merged with what was served from
    /// memory, and the server keeping again.
    fn merged(&mut self, now: Now, records: Vec<Record>, out: &mut Vec<Output>) {
        if !self.memory {
            return;
        }
        self.memory = false;
        let mut taken_back = 0;
        let mut kept = Vec::new();
        for record in kept::fold(records) {
            let address = record.address();
            let lasts = record.expires() > now.wall.as_secs();
            match (&record, self.bindings.get(&address)) {
                // An unexpired kept lease of another client wins, whether
                // the lease from memory lasts or not.
                (Record::Lease { client, .. }, Some(memory))
                    if lasts && *client != memory.client =>
                {
                    if memory.live {
                        out.push(Output::Ended(address));
                    }
                    if memory.ends > now.boot {
                        taken_back += 1;
                        // Kept as held by the client it was taken from,
                        // until its lease from memory ends: a server started
                        // again meanwhile gives the address to neither.
                        out.push(Output::Keep {
                            record: Record::Held {
                                address,
                                by: memory.hardware,
                                expires: memory.expires,
                            },
                            then: None,
                        });
                        self.taken.insert(
                            address,
                            Taken {
                                from: memory.hardware,
                                ends: memory.ends,
                            },
                        );
                    }
                    self.bindings.remove(&address);
                    kept.push(record);
                }
                // A lease served from memory stays where the kept record is
                // its own client's, has ended, or holds the address.
                (_, Some(_)) => {}
                (_, None) => kept.push(record),
            }
        }
        // What memory served is kept now.
        let served: Vec<(Ipv4Addr, Record)> = self
            .bindings
            .iter()
            .filter(|(_, binding)| binding.ends > now.boot)
            .map(|(address, binding)| (*address, lease_record(*address, binding)))
            .collect();
        self.taken_in(kept, now, out);
        for (address, record) in served {
            self.vouched.insert(address);
            out.push(Output::Keep { record, then: None });
        }
        out.push(Output::Said(Event::Merged { taken_back }));
    }

    /// A probe of `address` for `client`, which `asked` waits for, begun --
    /// or, where as many are under way as may be, nothing: the client asks
    /// again.
    fn probe(
        &mut self,
        now: Now,
        address: Ipv4Addr,
        (client, asked, why): (ClientKey, Message, Why),
        random: &mut dyn Randomness,
    ) {
        if self.probes.len() >= MOST_PROBES || self.probes.contains_key(&address) {
            return;
        }
        let probe = Probe::begun(address, self.network.hardware(), now.boot, random);
        self.probes.insert(
            address,
            Probing {
                probe,
                client,
                asked,
                why,
            },
        );
    }

    /// Whether the card `hardware` holds as many leases that last as a card
    /// may, and `client` holds none of them -- a client known from another
    /// card counts as a new one on this card: every
    /// identifier a card sends is another client (option 61), and a card
    /// gets [`MOST_PER_CARD`] leases at once whatever it calls itself.
    fn card_full(&self, now: Now, client: &ClientKey, hardware: HardwareAddress) -> bool {
        let lasting = |binding: &&Binding| binding.ends > now.boot;
        let own = self
            .bindings
            .values()
            .filter(lasting)
            .any(|binding| binding.client == *client && binding.hardware == hardware);
        !own && self
            .bindings
            .values()
            .filter(lasting)
            .filter(|binding| binding.hardware == hardware)
            .count()
            >= MOST_PER_CARD
    }

    /// Whether a probe for `client` is under way: then `asked`, its newer
    /// message, is the one its outcome answers.
    fn probing_for(&mut self, client: &ClientKey, asked: &Message) -> bool {
        self.probes
            .values_mut()
            .find(|probing| probing.client == *client && probing.why == Why::Asked)
            .map(|probing| probing.asked = asked.clone())
            .is_some()
    }

    /// Whether `address` must be probed before `client` is given it -- where
    /// no probe cleared it for the client a moment ago: a client served
    /// from memory may hold it still, a kept lease having taken it back; or
    /// no record vouches for it and it is not the client's own lease.
    fn needs_probe(&self, now: Now, address: Ipv4Addr, client: &ClientKey) -> bool {
        let cleared = self
            .cleared
            .get(&address)
            .is_some_and(|cleared| cleared.client == *client && cleared.ends > now.boot);
        let taken = self
            .taken
            .get(&address)
            .is_some_and(|taken| taken.ends > now.boot);
        let own = self
            .bindings
            .get(&address)
            .is_some_and(|binding| binding.client == *client && binding.proven);
        !cleared && (taken || (!self.vouched.contains(&address) && !own))
    }

    /// The address `client` is offered: the one it holds or held last here,
    /// the one it asks for where it may have it, or the first free one from
    /// its place in the part of the range it may be given -- the normal
    /// part, or from memory the reserve. None where none is left.
    fn choice(
        &self,
        now: Now,
        (client, hardware): (&ClientKey, HardwareAddress),
        requested: Option<Ipv4Addr>,
    ) -> Option<Ipv4Addr> {
        let own = self
            .bindings
            .iter()
            .filter(|(_, binding)| binding.client == *client)
            .max_by_key(|(_, binding)| binding.ends)
            .map(|(address, _)| *address)
            .filter(|address| self.free_for(now, *address, (client, None)));
        if own.is_some() {
            return own;
        }
        if let Some(requested) = requested.filter(|address| {
            self.refusal(now, *address, (client, hardware)).is_none()
                && (!self.memory || self.network.reserve().holds(*address))
        }) {
            return Some(requested);
        }
        if !self.room(now) {
            return None;
        }
        let part = if self.memory {
            self.network.reserve()
        } else {
            self.network.normal()
        };
        if part.is_empty() {
            return None;
        }
        let start = client.place(part.size());
        let mut lapsed: Option<(Duration, Ipv4Addr)> = None;
        for offset in 0..part.size() {
            let address = part.at(start + offset);
            if !self.free_for(now, address, (client, None)) {
                continue;
            }
            match self.bindings.get(&address) {
                None => return Some(address),
                Some(binding) => {
                    if lapsed.is_none_or(|(ends, _)| binding.ends < ends) {
                        lapsed = Some((binding.ends, address));
                    }
                }
            }
        }
        lapsed.map(|(_, address)| address)
    }

    /// Why `client` may not have `address` it asks for, where it may not;
    /// none where it may: the address is on the network, in the range --
    /// its normal part, or anywhere in it for a client asking for its own
    /// again from memory or holding it already --, a lease is left for a
    /// new client, and the address is free for it.
    fn refusal(
        &self,
        now: Now,
        address: Ipv4Addr,
        (client, hardware): (&ClientKey, HardwareAddress),
    ) -> Option<Nak> {
        let holds = self
            .bindings
            .get(&address)
            .is_some_and(|binding| binding.client == *client);
        let part = if holds || self.memory {
            self.network.in_range(address)
        } else {
            self.network.normal().holds(address)
        };
        if !self.network.on_network(address) {
            Some(Nak::OffNetwork)
        } else if !part {
            Some(Nak::OutsideRange)
        } else if !holds && !self.room(now) {
            Some(Nak::NoneLeft)
        } else if !self.free_for(now, address, (client, Some(hardware))) {
            Some(Nak::InUse)
        } else {
            None
        }
    }

    /// Whether a new client may be leased an address: fewer leases last
    /// than a network holds at once.
    fn room(&self, now: Now) -> bool {
        self.bindings
            .values()
            .filter(|binding| binding.ends > now.boot)
            .count()
            < network::MOST_LEASES
    }

    /// Whether `address` is free for `client`, asking for it from the card
    /// `asking` where it names it: no other client's lease that lasts, no
    /// hold that lasts but the asking card's own -- it holds the address,
    /// and names it --, no other client's offer that waits, no probe for
    /// another under way. Allocation names no card: a hold blocks it.
    fn free_for(
        &self,
        now: Now,
        address: Ipv4Addr,
        (client, asking): (&ClientKey, Option<HardwareAddress>),
    ) -> bool {
        let leased = self
            .bindings
            .get(&address)
            .is_some_and(|binding| binding.client != *client && binding.ends > now.boot);
        let held = self
            .held
            .get(&address)
            .is_some_and(|held| held.ends > now.boot && (held.declined || asking != Some(held.by)));
        let offered = self
            .offers
            .get(&address)
            .is_some_and(|offer| offer.client != *client && offer.ends > now.boot);
        let probed = self
            .probes
            .get(&address)
            .is_some_and(|probing| probing.client != *client);
        !leased && !held && !offered && !probed
    }

    /// `address` leased to `client` for a lease's time: kept, then
    /// acknowledged -- from memory acknowledged alone -- and told; any other
    /// address the client held here ended.
    fn grant(
        &mut self,
        now: Now,
        address: Ipv4Addr,
        client: ClientKey,
        asked: &Message,
        out: &mut Vec<Output>,
    ) {
        for (other, binding) in &mut self.bindings {
            if *other != address && binding.client == client {
                end(self.memory, now, (*other, binding), out);
            }
        }
        // Another client's lease of it ended by the boot clock, its end not
        // yet told where the server was not woken since; or the client's
        // own, told of another card.
        if self.bindings.get(&address).is_some_and(|binding| {
            binding.live && (binding.client != client || binding.hardware != asked.hardware)
        }) {
            out.push(Output::Ended(address));
        }
        self.offers.remove(&address);
        self.cleared.remove(&address);
        self.held.remove(&address);
        self.taken.remove(&address);
        let time = self.lease_time();
        let binding = Binding {
            client,
            hardware: asked.hardware,
            host_name: asked.options.get(option::HOST_NAME).and_then(HostName::of),
            ends: now.boot + time,
            expires: now.wall_after(time),
            live: true,
            proven: true,
        };
        let reply = self.leased(Kind::Ack, asked, address, time);
        let told = served(address, &binding);
        if self.memory {
            out.push(Output::Send(reply));
        } else {
            self.vouched.insert(address);
            out.push(Output::Keep {
                record: lease_record(address, &binding),
                then: Some(reply),
            });
        }
        self.bindings.insert(address, binding);
        out.push(Output::Leased(told));
    }

    /// `address` held by `by` for a lease's time -- `declined` by it, or
    /// held by it on the wire --, its lease ended where it had one, and the
    /// end and the hold kept.
    fn hold(
        &mut self,
        now: Now,
        address: Ipv4Addr,
        (by, declined): (HardwareAddress, bool),
        out: &mut Vec<Output>,
    ) {
        if let Some(mut binding) = self.bindings.remove(&address) {
            end(self.memory, now, (address, &mut binding), out);
        }
        let time = self.lease_time();
        self.held.insert(
            address,
            Held {
                by,
                ends: now.boot + time,
                declined,
            },
        );
        // A hold vouches for nothing, nor does a lease it ended: once it
        // ends, the address is probed before it is given again, the card
        // that held it perhaps there still.
        self.vouched.remove(&address);
        if !self.memory {
            let expires = now.wall_after(time);
            let record = if declined {
                Record::Declined {
                    address,
                    by,
                    expires,
                }
            } else {
                Record::Held {
                    address,
                    by,
                    expires,
                }
            };
            out.push(Output::Keep { record, then: None });
        }
    }

    /// How long a lease lasts now.
    fn lease_time(&self) -> Duration {
        if self.memory {
            network::MEMORY_LEASE.min(self.network.lease())
        } else {
            self.network.lease()
        }
    }

    /// Whether a client's message names this server, or none.
    fn addressed_here(&self, asked: &Message) -> bool {
        match asked.options.server_identifier() {
            None => true,
            Some(server) => server == Ok(self.network.own()),
        }
    }

    /// A reply of `kind` giving `address` for `time`, to where RFC 2131's
    /// section 4.1 sends it -- an acknowledgement of a discovery with
    /// Rapid Commit's option (RFC 4039, section 4).
    fn leased(&self, kind: Kind, asked: &Message, address: Ipv4Addr, time: Duration) -> Reply {
        let mut reply = Message::new(kind, asked.transaction, asked.hardware);
        reply.broadcast = asked.broadcast;
        reply.your_address = address;
        // A network's lease fits the option's 32 bits, which `Network::new`
        // holds.
        let seconds = u32::try_from(time.as_secs()).unwrap_or(u32::MAX);
        reply.options.insert(
            option::SERVER_IDENTIFIER,
            self.network.own().octets().to_vec(),
        );
        reply
            .options
            .insert(option::LEASE_TIME, seconds.to_be_bytes().to_vec());
        reply
            .options
            .insert(option::RENEWAL_TIME, (seconds / 2).to_be_bytes().to_vec());
        reply.options.insert(
            option::REBINDING_TIME,
            (seconds / 8 * 7).to_be_bytes().to_vec(),
        );
        if kind == Kind::Ack && asked.kind == Kind::Discover {
            reply.options.insert(option::RAPID_COMMIT, Vec::new());
        }
        self.told(&mut reply, asked);
        let to = if !asked.client_address.is_unspecified() {
            Destination {
                hardware: asked.hardware,
                address: asked.client_address,
            }
        } else if asked.broadcast {
            BROADCAST
        } else {
            Destination {
                hardware: asked.hardware,
                address,
            }
        };
        Reply { message: reply, to }
    }

    /// What every lease carries, onto `reply` to `asked`: the network's
    /// options, its encrypted resolvers where the client asks for them, and
    /// the client's identifier echoed (RFC 6842) -- all in the order the
    /// client asked for them in.
    fn told(&self, reply: &mut Message, asked: &Message) {
        if !reply.options.contains(option::SERVER_IDENTIFIER) {
            reply.options.insert(
                option::SERVER_IDENTIFIER,
                self.network.own().octets().to_vec(),
            );
        }
        for (code, value) in self.network.told() {
            reply.options.insert(*code, value.clone());
        }
        let wanted = asked
            .options
            .get(option::PARAMETER_REQUEST_LIST)
            .unwrap_or_default();
        if let Some(encrypted) = self.network.encrypted()
            && wanted.contains(&option::ENCRYPTED_DNS)
        {
            reply
                .options
                .insert(option::ENCRYPTED_DNS, encrypted.to_vec());
        }
        echoed(reply, asked);
        ordered(reply, asked);
    }

    /// The refusal of `asked` (section 4.3.2) for `why`, said in its
    /// Message option (RFC 2131, Table 3, a SHOULD) and sent to every card:
    /// the client may hold no address to be reached at.
    fn refused(&self, asked: &Message, why: Nak) -> Reply {
        let mut reply = Message::new(Kind::Nak, asked.transaction, asked.hardware);
        reply.broadcast = asked.broadcast;
        reply.options.insert(
            option::SERVER_IDENTIFIER,
            self.network.own().octets().to_vec(),
        );
        reply
            .options
            .insert(option::MESSAGE, why.to_string().into_bytes());
        echoed(&mut reply, asked);
        ordered(&mut reply, asked);
        Reply {
            message: reply,
            to: BROADCAST,
        }
    }

    /// What has passed forgotten, and the time to be woken at set to the
    /// earliest time something is due: a probe's next step, or a lease's
    /// end.
    fn rewake(&mut self, now: Now) {
        self.offers.retain(|_, offer| offer.ends > now.boot);
        self.cleared.retain(|_, cleared| cleared.ends > now.boot);
        self.held.retain(|_, held| held.ends > now.boot);
        self.taken.retain(|_, taken| taken.ends > now.boot);
        self.forget(now);
        let probes = self.probes.values().map(|probing| probing.probe.wake());
        let ends = self
            .bindings
            .values()
            .filter(|binding| binding.live)
            .map(|binding| binding.ends);
        self.wake = probes.chain(ends).min();
    }

    /// The oldest ended leases forgotten, where more are held than a
    /// network leases at once -- what keeps the server's memory bounded
    /// whatever its clients do.
    fn forget(&mut self, now: Now) {
        let excess = self.bindings.len().saturating_sub(network::MOST_LEASES);
        if excess == 0 {
            return;
        }
        let mut ended: Vec<(Duration, Ipv4Addr)> = self
            .bindings
            .iter()
            .filter(|(_, binding)| binding.ends <= now.boot && !binding.live)
            .map(|(address, binding)| (binding.ends, *address))
            .collect();
        ended.sort_unstable();
        for (_, address) in ended.into_iter().take(excess) {
            self.bindings.remove(&address);
        }
    }
}

/// Every card's destination: the limited broadcast address.
const BROADCAST: Destination = Destination {
    hardware: HardwareAddress::BROADCAST,
    address: Ipv4Addr::BROADCAST,
};

/// The lease `binding` of `address` ended now: told, and kept so but by a
/// server serving from `memory`.
fn end(
    memory: bool,
    now: Now,
    (address, binding): (Ipv4Addr, &mut Binding),
    out: &mut Vec<Output>,
) {
    binding.ends = binding.ends.min(now.boot);
    binding.expires = binding.expires.min(now.wall.as_secs());
    if binding.live {
        binding.live = false;
        out.push(Output::Ended(address));
    }
    if !memory {
        out.push(Output::Keep {
            record: lease_record(address, binding),
            then: None,
        });
    }
}

/// Whether `hardware` is one card's: neither nought nor a group's.
fn is_card(hardware: HardwareAddress) -> bool {
    hardware.0 != [0; 6] && hardware.0[0] & 1 == 0
}

/// The client's identifier, where it sent one, onto `reply` (RFC 6842).
fn echoed(reply: &mut Message, asked: &Message) {
    if let Some(identifier) = asked.options.client_identifier() {
        reply
            .options
            .insert(option::CLIENT_IDENTIFIER, identifier.to_vec());
    }
}

/// The options of `reply` in the order `asked`'s Parameter Request List
/// names them (RFC 2132, section 9.8, which has a server try it), each at
/// its first mention; those it does not name after them, in the order they
/// were in -- but the subnet mask before the router where the reply holds
/// both (RFC 2132, section 3.3, a MUST a list does not lift): where the
/// list's order puts the router first, the mask just before it.
fn ordered(reply: &mut Message, asked: &Message) {
    let wanted = asked
        .options
        .get(option::PARAMETER_REQUEST_LIST)
        .unwrap_or_default();
    let rank = |code: u8| {
        wanted
            .iter()
            .position(|named| *named == code)
            .unwrap_or(wanted.len())
    };
    // Each option's rank, then its position: the options of one rank keep
    // their order.
    let mut ranked: Vec<(usize, usize)> = reply
        .options
        .codes()
        .enumerate()
        .map(|(position, code)| (rank(code), position))
        .collect();
    ranked.sort_unstable();
    let mut order: Vec<usize> = ranked.into_iter().map(|(_, position)| position).collect();
    let codes: Vec<u8> = reply.options.codes().collect();
    let at = |order: &[usize], code: u8| {
        order
            .iter()
            .position(|position| codes.get(*position) == Some(&code))
    };
    if let (Some(mask), Some(router)) =
        (at(&order, option::SUBNET_MASK), at(&order, option::ROUTER))
        && router < mask
    {
        let taken = order.remove(mask);
        order.insert(router, taken);
    }
    reply.options.reorder(&order);
}

/// The served lease the model is told of `address` by `binding`.
fn served(address: Ipv4Addr, binding: &Binding) -> Served {
    Served {
        address,
        hardware: binding.hardware,
        host_name: binding.host_name.clone(),
        expires: binding.expires,
    }
}

/// The record that keeps `binding` of `address`.
fn lease_record(address: Ipv4Addr, binding: &Binding) -> Record {
    Record::Lease {
        address,
        client: binding.client.clone(),
        hardware: binding.hardware,
        host_name: binding.host_name.clone(),
        expires: binding.expires,
    }
}
