// SPDX-License-Identifier: Apache-2.0

//! The `DHCPv4` client of one link (RFC 2131), as a state machine that
//! decides and does nothing: the link's engine (roadmap M21.6) hands it
//! what it heard and when, and does what it answers -- sends a message,
//! wakes it, probes an address, reports a lease. No socket, no clock, no
//! randomness of its own: every rule is tested without a network, and
//! whatever drives it, the decisions are these.
//!
//! ## How it differs from what it replaces
//!
//! - **Rapid Commit** (RFC 4039) on the project's own network: an address in
//!   two messages rather than four. NetworkManager has none.
//! - **INIT-REBOOT only on a network the machine recognised** (RFC 2131,
//!   section 3.2; RFC 7844, section 3.3): the remembered lease is handed in
//!   only where the network's fingerprint matched and the card's address did
//!   not change, and the request falls back to a discovery after one second
//!   unanswered. NetworkManager asks for its old address on every network.
//! - **Never gives up**: a discovery is sent again and again, doubling to a
//!   minute, as long as the link is up; NetworkManager gives up after four
//!   tries of 45 seconds and waits five minutes, and an uplink stayed
//!   offline three minutes after its server came back (measurement 0059).
//! - **The broadcast flag** after two unanswered discoveries: some bridges
//!   drop a unicast offer to an address not yet the client's.
//! - **Renewing and rebinding** retransmit at half the time left, a minute
//!   at least (RFC 2131, section 4.4.5), not every minute.
//! - **No FORCERENEW** (RFC 3203 asks it authenticated, and atomos
//!   authenticates nothing; CVE-2020-13529), and no release unless the
//!   network is forgotten.
//! - **A reply for another client** -- another card, another transaction,
//!   another client identifier (RFC 6842, section 3) -- is discarded.
//!
//! The address a lease gives is probed before it is used, and declined
//! where another card holds it (RFC 2131, section 3.1, step 5): the client
//! asks the engine to probe ([`Output::Probe`]), which runs [`crate::acd`]'s
//! detector of the lease's authority, and is told the outcome. After a
//! decline it waits ten seconds before it asks again, a minute after ten
//! conflicts (RFC 5227, section 2.1.1).

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use atomos_publicsuffix::SuffixList;

use crate::acd::{self, Authority};
use crate::lease::{Lease, Lifetime, Link, Refusal};
use crate::message::{HardwareAddress, Kind, Message, Op};
use crate::privacy::Standing;
use crate::{Randomness, option};

/// The longest the first discovery waits, at random: enough to keep the
/// clients of one power failure apart, not the RFC's one to ten seconds
/// (RFC 2131, section 4.4.1), which a machine would wait on every boot.
const FIRST_DISCOVERY: Duration = Duration::from_millis(50);

/// The first retransmission's wait (n-dhcp4's two seconds, the RFC's four
/// written for 10 Mb/s Ethernet), doubled each time.
const FIRST_RETRANSMISSION: Duration = Duration::from_secs(2);

/// The longest a retransmission waits (RFC 2131, section 4.1).
const LONGEST_RETRANSMISSION: Duration = Duration::from_secs(64);

/// The randomisation added to each retransmission's wait.
const RETRANSMISSION_SPREAD: Duration = Duration::from_secs(1);

/// How many requests for an offer are sent before the client discovers
/// again.
const REQUESTS: u32 = 4;

/// How long an INIT-REBOOT request waits before a discovery.
const REBOOT_WAIT: Duration = Duration::from_secs(1);

/// How many discoveries go unanswered before the broadcast flag is set.
const BEFORE_BROADCAST: u32 = 2;

/// How many discoveries go unanswered before the link is said to have no
/// server, which link-local addressing may follow.
const BEFORE_UNANSWERED: u32 = 3;

/// The least time between retransmissions while renewing or rebinding (RFC
/// 2131, section 4.4.5).
const LEAST_RENEWAL_RETRANSMISSION: Duration = Duration::from_secs(60);

/// How long a decline waits before the client asks again (RFC 2131, section
/// 3.1: ten seconds at least).
const AFTER_DECLINE: Duration = Duration::from_secs(10);

/// How many conflicts before one attempt a minute (RFC 5227's
/// `MAX_CONFLICTS` and `RATE_LIMIT_INTERVAL`).
const MOST_CONFLICTS: u32 = 10;
const RATE_LIMIT_INTERVAL: Duration = Duration::from_secs(60);

/// The IPv4 and UDP headers a message is carried in.
const HEADERS: u16 = 28;

/// What a client is for: its card, whose network it is on, and what it
/// remembers of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Configuration {
    /// The card it speaks through, as its address is now: randomised on a
    /// foreign network by the Network Manager before the client starts.
    pub hardware: HardwareAddress,
    /// Whose network the link is on.
    pub standing: Standing,
    /// What the card can carry.
    pub link: Link,
    /// The public suffixes refused as search domains.
    pub suffixes: Arc<SuffixList>,
    /// The address the client held last on this network: handed in only
    /// where the network was recognised by its fingerprint, the card's
    /// address is the same, and the lease had not run out -- what makes
    /// INIT-REBOOT and asking for the address again safe (RFC 7844, section
    /// 3.3).
    pub remembered: Option<Ipv4Addr>,
}

/// What the client is told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input {
    /// The link can send, and the client is to acquire an address: told
    /// once the link transmits (`atomos_netlink::route::KernelLink::transmits`,
    /// REQ-NETLINK-9), never as soon as it is up -- a discovery sent out of
    /// a link whose state the kernel has not yet written is dropped.
    Started,
    /// A server's message was heard.
    Received(Message),
    /// The time it asked to be woken at came.
    Woken,
    /// The outcome of the probe it asked for.
    Probed(Probe),
    /// The address it holds was given up to a conflict ([`acd`]'s detector
    /// said so).
    Conflicted,
    /// The link lost its carrier: a probe asked for is abandoned, and its
    /// outcome no longer heard.
    CarrierLost,
    /// The link has its carrier again, and transmits, by the same rule as
    /// [`Input::Started`].
    CarrierRegained,
    /// The link is on another network than the one the lease is of -- its
    /// fingerprint changed --, which this configuration is for: the card's
    /// address there, whose network it is and what is remembered of it. It
    /// replaces the last before anything is sent, so that nothing the
    /// machine told the last network -- its name, its identity, its card's
    /// address -- is told the next (RFC 7844, section 3).
    NetworkChanged(Box<Configuration>),
    /// The network is forgotten: the lease is given back.
    Released,
}

/// What a probe of an address found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    /// Nobody else holds it.
    Clear,
    /// The card `by` holds it.
    Conflict {
        /// The other card.
        by: HardwareAddress,
    },
}

/// Where a message goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Destination {
    /// Every server on the link, from the unspecified address unless the
    /// message's client address is the client's.
    Broadcast,
    /// The server at this address, from the client's address.
    Server(Ipv4Addr),
}

/// Why a lease is lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Loss {
    /// It ran out.
    Expired,
    /// A server refused it.
    Refused,
    /// Another card holds the address.
    Conflicted,
    /// The link is on another network.
    Moved,
    /// The client gave it back.
    Released,
    /// The server gave another address in its place.
    Replaced,
}

/// What the client asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    /// Send this message.
    Send {
        /// The message.
        message: Message,
        /// Where to.
        to: Destination,
    },
    /// Wake it at this time.
    Wake(Duration),
    /// Probe this address with conflict detection of this authority, and
    /// tell the outcome ([`Input::Probed`]).
    Probe {
        /// The address.
        address: Ipv4Addr,
        /// Whose it is.
        authority: Authority,
    },
    /// A lease, bound: configure its address and routes.
    Bound(Lease),
    /// The lease held, renewed: its times and options anew.
    Renewed(Lease),
    /// The lease held of this address is lost: take it away.
    Lost {
        /// The address.
        address: Ipv4Addr,
        /// Why.
        loss: Loss,
    },
    /// No server answered three discoveries: the link may have none, and
    /// link-local addressing may follow.
    Unanswered,
    /// A message heard was not taken, and why.
    Ignored(String),
}

/// Where the client is.
#[derive(Debug, Clone, PartialEq, Eq)]
enum State {
    /// Not started, or released.
    Idle,
    /// Waiting to send the first discovery.
    Starting,
    /// Discovering: how many discoveries were sent.
    Selecting(u32),
    /// Requesting the address `offered` of `server`: how many requests were
    /// sent.
    Requesting {
        /// The offered address.
        offered: Ipv4Addr,
        /// The server that offered it.
        server: Ipv4Addr,
        /// How many requests were sent.
        sent: u32,
    },
    /// Asking for the remembered or held address without knowing the
    /// server (INIT-REBOOT).
    Rebooting(Ipv4Addr),
    /// Waiting for the probe of a lease's address.
    Probing(Box<Lease>),
    /// Holding a lease.
    Bound,
    /// Renewing from its server.
    Renewing,
    /// Rebinding from any server.
    Rebinding,
    /// Waiting after a decline or refusals before discovering again.
    Holding,
    /// The link has no carrier, and no lease is held.
    Paused,
}

/// The DHCP client of one link.
#[derive(Debug, Clone)]
pub struct Client {
    configuration: Configuration,
    state: State,
    /// The lease held, if one is.
    lease: Option<Lease>,
    /// The transaction going.
    transaction: u32,
    /// When it began, for the seconds a message says.
    began: Duration,
    /// The seconds the last discovery said, which the requests that answer
    /// its offer say too (RFC 2131, section 4.4.1).
    discovered: u16,
    /// What orders the options of the transaction's messages on a foreign
    /// network, drawn as it begins: its retransmissions alike, the next
    /// transaction's apart (RFC 7844, section 3.1).
    order: u64,
    /// Whether the transaction's discoveries ask to be answered by
    /// broadcast, which its requests then ask too.
    broadcast: bool,
    /// When the client is to be woken.
    wake: Option<Duration>,
    /// Whether the link has its carrier.
    carrier: bool,
    /// Whether it said the link has no server since it last bound.
    said_unanswered: bool,
    /// Refusals in a row.
    refusals: u32,
    /// Conflicts in a row.
    conflicts: u32,
}

impl Client {
    /// The client of `configuration`, idle.
    #[must_use]
    pub fn new(configuration: Configuration) -> Self {
        Self {
            configuration,
            state: State::Idle,
            lease: None,
            transaction: 0,
            began: Duration::ZERO,
            discovered: 0,
            order: 0,
            broadcast: false,
            wake: None,
            carrier: true,
            said_unanswered: false,
            refusals: 0,
            conflicts: 0,
        }
    }

    /// The lease it holds.
    #[must_use]
    pub fn lease(&self) -> Option<&Lease> {
        self.lease.as_ref()
    }

    /// What `input` at `now` asks, `random` drawing transactions, times and
    /// orders.
    pub fn step(
        &mut self,
        now: Duration,
        input: Input,
        random: &mut dyn Randomness,
    ) -> Vec<Output> {
        let mut out = Vec::new();
        match input {
            Input::Started => {
                self.carrier = true;
                if matches!(self.state, State::Idle | State::Paused) {
                    self.start(now, random, &mut out);
                }
            }
            Input::Received(message) => self.received(now, &message, random, &mut out),
            Input::Woken => {
                if self.wake.is_some_and(|wake| now >= wake) {
                    self.wake = None;
                    self.woken(now, random, &mut out);
                }
            }
            Input::Probed(probe) => self.probed(now, probe, random, &mut out),
            Input::Conflicted => {
                if let Some(lease) = self.lease.take() {
                    self.decline(now, &lease, &mut out);
                    out.push(Output::Lost {
                        address: lease.address,
                        loss: Loss::Conflicted,
                    });
                }
            }
            Input::CarrierLost => {
                self.carrier = false;
                // A probe without a carrier never ends: abandoned, and a
                // lease held kept to its times -- renewed, rebound and run
                // out as though the probe were never asked.
                if let (State::Probing(_), Some(lease)) = (&self.state, self.lease.clone()) {
                    self.state = State::Bound;
                    self.held(now, &lease, random, &mut out);
                }
                if self.lease.is_none() && self.state != State::Idle {
                    self.state = State::Paused;
                    self.wake = None;
                }
            }
            Input::CarrierRegained => {
                self.carrier = true;
                match (&self.state, &self.lease) {
                    (State::Paused, _) => self.start(now, random, &mut out),
                    (
                        State::Bound | State::Renewing | State::Rebinding | State::Probing(_),
                        Some(lease),
                    ) => {
                        let address = lease.address;
                        self.reboot(now, address, random, &mut out);
                    }
                    _ => {}
                }
            }
            Input::NetworkChanged(configuration) => {
                if let Some(lease) = self.lease.take() {
                    out.push(Output::Lost {
                        address: lease.address,
                        loss: Loss::Moved,
                    });
                }
                self.configuration = *configuration;
                self.refusals = 0;
                self.conflicts = 0;
                self.said_unanswered = false;
                if self.state != State::Idle {
                    self.start(now, random, &mut out);
                }
            }
            Input::Released => {
                if let Some(lease) = self.lease.take() {
                    let mut message = self.message(Kind::Release, now);
                    message.client_address = lease.address;
                    message
                        .options
                        .insert(option::SERVER_IDENTIFIER, lease.server.octets().to_vec());
                    self.send(message, Destination::Server(lease.server), &mut out);
                    out.push(Output::Lost {
                        address: lease.address,
                        loss: Loss::Released,
                    });
                }
                // Given back: never asked for again by INIT-REBOOT.
                self.configuration.remembered = None;
                self.state = State::Idle;
                self.wake = None;
            }
        }
        out
    }

    /// A new acquisition: INIT-REBOOT for a remembered address, a discovery
    /// after a moment otherwise.
    fn start(&mut self, now: Duration, random: &mut dyn Randomness, out: &mut Vec<Output>) {
        if !self.carrier {
            self.state = State::Paused;
            return;
        }
        if let Some(remembered) = self.configuration.remembered {
            self.reboot(now, remembered, random, out);
            return;
        }
        self.state = State::Starting;
        self.wake_at(
            now + acd::between(Duration::ZERO, FIRST_DISCOVERY, random),
            out,
        );
    }

    /// An INIT-REBOOT request for `address` (RFC 2131, section 4.4.2): a
    /// new transaction, broadcast, and a discovery after a second without
    /// an answer.
    fn reboot(
        &mut self,
        now: Duration,
        address: Ipv4Addr,
        random: &mut dyn Randomness,
        out: &mut Vec<Output>,
    ) {
        self.begin(now, random);
        self.state = State::Rebooting(address);
        let mut message = self.message(Kind::Request, now);
        message
            .options
            .insert(option::REQUESTED_ADDRESS, address.octets().to_vec());
        self.send(message, Destination::Broadcast, out);
        self.wake_at(now + REBOOT_WAIT, out);
    }

    /// A discovery, the `sent`th of the transaction.
    fn discover(
        &mut self,
        now: Duration,
        sent: u32,
        random: &mut dyn Randomness,
        out: &mut Vec<Output>,
    ) {
        if sent == 0 {
            self.begin(now, random);
        }
        if sent == BEFORE_UNANSWERED && !self.said_unanswered {
            self.said_unanswered = true;
            out.push(Output::Unanswered);
        }
        self.broadcast = sent >= BEFORE_BROADCAST;
        let mut message = self.message(Kind::Discover, now);
        // No address asked for: a remembered one is asked by INIT-REBOOT
        // before any discovery, and forgotten once that fails.
        message.broadcast = self.broadcast;
        if self.configuration.standing.rapid_commit() {
            message.options.insert(option::RAPID_COMMIT, Vec::new());
        }
        self.discovered = message.seconds;
        self.send(message, Destination::Broadcast, out);
        self.state = State::Selecting(sent + 1);
        self.wake_at(now + backoff(sent, random), out);
    }

    /// A request of the address `offered` of `server`, the `sent`th.
    fn request(
        &mut self,
        now: Duration,
        (offered, server, sent): (Ipv4Addr, Ipv4Addr, u32),
        random: &mut dyn Randomness,
        out: &mut Vec<Output>,
    ) {
        let mut message = self.message(Kind::Request, now);
        // The seconds of the discovery the offer answered: a server that
        // answers only once a client waited long -- a standby -- takes the
        // request it offered for.
        message.seconds = self.discovered;
        message.broadcast = self.broadcast;
        message
            .options
            .insert(option::REQUESTED_ADDRESS, offered.octets().to_vec());
        message
            .options
            .insert(option::SERVER_IDENTIFIER, server.octets().to_vec());
        self.send(message, Destination::Broadcast, out);
        self.state = State::Requesting {
            offered,
            server,
            sent: sent + 1,
        };
        self.wake_at(now + backoff(sent, random), out);
    }

    /// The time asked to be woken at came.
    fn woken(&mut self, now: Duration, random: &mut dyn Randomness, out: &mut Vec<Output>) {
        match (self.state.clone(), self.lease.clone()) {
            (State::Starting | State::Holding, _) => self.discover(now, 0, random, out),
            (State::Selecting(sent), _) => self.discover(now, sent, random, out),
            (
                State::Requesting {
                    offered,
                    server,
                    sent,
                },
                _,
            ) => {
                if sent < REQUESTS {
                    self.request(now, (offered, server, sent), random, out);
                } else {
                    self.discover(now, 0, random, out);
                }
            }
            // An INIT-REBOOT unanswered: a lease held stays, as the kernel
            // keeps its address, once a probe found nobody else holding it
            // -- the carrier came back, and another host may have taken it
            // meanwhile (RFC 5227, section 2.1); without one, a discovery.
            (State::Rebooting(_), Some(lease)) => {
                out.push(Output::Probe {
                    address: lease.address,
                    authority: Authority::Learnt,
                });
                self.state = State::Probing(Box::new(lease));
            }
            (State::Rebooting(_), None) => {
                self.configuration.remembered = None;
                self.discover(now, 0, random, out);
            }
            (State::Bound | State::Renewing | State::Rebinding, Some(lease)) => {
                self.held(now, &lease, random, out);
            }
            // Idle, probing and paused wait for something else; bound,
            // renewing and rebinding never are without a lease.
            _ => {}
        }
    }

    /// A lease held, at `now`: renewed from its server after T1, rebound
    /// from any after T2, lost at its end -- each retransmitted at half the
    /// time left, a minute at least.
    fn held(
        &mut self,
        now: Duration,
        lease: &Lease,
        random: &mut dyn Randomness,
        out: &mut Vec<Output>,
    ) {
        let Lifetime::Finite {
            renew,
            rebind,
            expire,
        } = lease.lifetime
        else {
            self.state = State::Bound;
            return;
        };
        if now >= expire {
            // A lease run out is no address to ask for again unasked
            // (RFC 2131, section 3.2): a discovery, not INIT-REBOOT.
            self.lease = None;
            self.configuration.remembered = None;
            out.push(Output::Lost {
                address: lease.address,
                loss: Loss::Expired,
            });
            self.start(now, random, out);
            return;
        }
        if now < renew {
            self.state = State::Bound;
            self.wake_at(renew, out);
            return;
        }
        let (state, deadline, to) = if now < rebind {
            (State::Renewing, rebind, Destination::Server(lease.server))
        } else {
            (State::Rebinding, expire, Destination::Broadcast)
        };
        if self.state != state {
            self.begin(now, random);
        }
        self.state = state;
        let mut message = self.message(Kind::Request, now);
        message.client_address = lease.address;
        self.send(message, to, out);
        let half = deadline.saturating_sub(now) / 2;
        self.wake_at(
            (now + half.max(LEAST_RENEWAL_RETRANSMISSION)).min(deadline),
            out,
        );
    }

    /// A server's `message` heard.
    fn received(
        &mut self,
        now: Duration,
        message: &Message,
        random: &mut dyn Randomness,
        out: &mut Vec<Output>,
    ) {
        if let Some(why) = self.foreign(message) {
            out.push(Output::Ignored(why));
            return;
        }
        match (self.state.clone(), message.kind) {
            (_, Kind::ForceRenew) => out.push(Output::Ignored(
                "a FORCERENEW, which atomos never takes: it is not authenticated (RFC 3203, \
                 section 6)"
                    .to_owned(),
            )),
            (State::Selecting(_), Kind::Offer) => match self.leased(message, now, random) {
                Ok(lease) => {
                    self.request(now, (lease.address, lease.server, 0), random, out);
                }
                Err(refusal) => out.push(Output::Ignored(format!(
                    "an offer: {}",
                    atomos_error::said(&refusal)
                ))),
            },
            (State::Selecting(_), Kind::Ack)
                if self.configuration.standing.rapid_commit() && message.options.rapid_commit() =>
            {
                self.acknowledged(now, message, Authority::Learnt, random, out);
            }
            (
                State::Requesting {
                    offered, server, ..
                },
                Kind::Ack,
            ) if message.your_address == offered && from(message, server) => {
                self.acknowledged(now, message, Authority::Learnt, random, out);
            }
            (State::Requesting { server, .. }, Kind::Nak) if from(message, server) => {
                self.refused(now, random, out);
            }
            (State::Rebooting(address), Kind::Ack) if message.your_address == address => {
                // Probed whole, whether remembered or held as the carrier
                // came back: a link newly connected probes before it uses an
                // address (RFC 5227, section 2.1), as another host may have
                // taken it while the machine was away -- and a server's
                // word is no probe.
                self.acknowledged(now, message, Authority::Learnt, random, out);
            }
            // Renewing asks the lease's server alone, and is answered and
            // refused by it alone; INIT-REBOOT and rebinding ask any.
            (State::Renewing | State::Rebinding, Kind::Ack)
                if self.state == State::Rebinding
                    || self.answered_by_the_lease_s_server(message) =>
            {
                let authority = if self
                    .lease
                    .as_ref()
                    .is_some_and(|lease| lease.address == message.your_address)
                {
                    Authority::Confirmed
                } else {
                    Authority::Learnt
                };
                self.acknowledged(now, message, authority, random, out);
            }
            (State::Renewing, Kind::Nak) if self.answered_by_the_lease_s_server(message) => {
                self.refused(now, random, out);
            }
            (State::Rebooting(_) | State::Rebinding, Kind::Nak) => {
                self.refused(now, random, out);
            }
            (_, kind) => out.push(Output::Ignored(format!("a {kind} where none is awaited"))),
        }
    }

    /// Whether `message` is an answer of the server of the lease held.
    /// It must name itself (RFC 2131, table 3): one that does not is
    /// nobody's to believe.
    fn answered_by_the_lease_s_server(&self, message: &Message) -> bool {
        self.lease
            .as_ref()
            .is_some_and(|lease| message.options.server_identifier() == Some(Ok(lease.server)))
    }

    /// Why `message` is not this client's to read, where it is not: not a
    /// server's, for another transaction or card, or for another client's
    /// identifier (RFC 6842, section 3).
    fn foreign(&self, message: &Message) -> Option<String> {
        if message.op != Op::Reply {
            return Some("a client's message".to_owned());
        }
        if message.transaction != self.transaction
            || message.hardware != self.configuration.hardware
        {
            return Some("a reply to another transaction or card".to_owned());
        }
        let ours = self
            .configuration
            .standing
            .client_identifier(self.configuration.hardware);
        if message
            .options
            .client_identifier()
            .is_some_and(|theirs| theirs != ours.as_slice())
        {
            return Some("a reply to another client's identifier (RFC 6842)".to_owned());
        }
        None
    }

    /// The lease `message` gives, by the policy.
    fn leased(
        &self,
        message: &Message,
        now: Duration,
        random: &mut dyn Randomness,
    ) -> Result<Lease, Refusal> {
        Lease::of(
            message,
            (
                &self.configuration.standing,
                self.configuration.link,
                &self.configuration.suffixes,
            ),
            now,
            random,
        )
    }

    /// An acknowledgement taken: its address probed by `authority`.
    fn acknowledged(
        &mut self,
        now: Duration,
        message: &Message,
        authority: Authority,
        random: &mut dyn Randomness,
        out: &mut Vec<Output>,
    ) {
        match self.leased(message, now, random) {
            Ok(lease) => {
                out.push(Output::Probe {
                    address: lease.address,
                    authority,
                });
                self.state = State::Probing(Box::new(lease));
            }
            Err(refusal) => out.push(Output::Ignored(format!(
                "an acknowledgement: {}",
                atomos_error::said(&refusal)
            ))),
        }
    }

    /// A refusal heard: a lease held is lost, and the client discovers
    /// again -- at once the first time, then after a wait doubling to a
    /// minute.
    fn refused(&mut self, now: Duration, random: &mut dyn Randomness, out: &mut Vec<Output>) {
        if let Some(lease) = self.lease.take() {
            out.push(Output::Lost {
                address: lease.address,
                loss: Loss::Refused,
            });
        }
        self.configuration.remembered = None;
        self.refusals += 1;
        if self.refusals == 1 {
            self.start(now, random, out);
        } else {
            self.state = State::Holding;
            let wait = FIRST_RETRANSMISSION
                .saturating_mul(1 << (self.refusals - 2).min(5))
                .min(LONGEST_RETRANSMISSION);
            self.wake_at(now + wait, out);
        }
    }

    /// The probe's outcome.
    fn probed(
        &mut self,
        now: Duration,
        probe: Probe,
        random: &mut dyn Randomness,
        out: &mut Vec<Output>,
    ) {
        let State::Probing(lease) = self.state.clone() else {
            return;
        };
        match probe {
            Probe::Clear => {
                // The lease held itself, probed as the carrier came back and
                // no server answered: kept as it was, nothing to configure.
                let kept = self.lease.as_ref() == Some(&*lease);
                let renewed = self
                    .lease
                    .as_ref()
                    .is_some_and(|held| held.address == lease.address);
                if let Some(held) = self.lease.take()
                    && !renewed
                {
                    out.push(Output::Lost {
                        address: held.address,
                        loss: Loss::Replaced,
                    });
                }
                self.refusals = 0;
                self.conflicts = 0;
                self.said_unanswered = false;
                self.configuration.remembered = Some(lease.address);
                if renewed && !kept {
                    out.push(Output::Renewed((*lease).clone()));
                } else if !renewed {
                    out.push(Output::Bound((*lease).clone()));
                }
                self.lease = Some((*lease).clone());
                self.state = State::Bound;
                self.held(now, &lease, random, out);
            }
            Probe::Conflict { .. } => {
                if let Some(held) = self.lease.take() {
                    out.push(Output::Lost {
                        address: held.address,
                        loss: Loss::Conflicted,
                    });
                }
                self.decline(now, &lease, out);
            }
        }
    }

    /// `lease`'s address declined (RFC 2131, section 3.1, step 5), and the
    /// client holding ten seconds, a minute after ten conflicts.
    fn decline(&mut self, now: Duration, lease: &Lease, out: &mut Vec<Output>) {
        let mut message = self.message(Kind::Decline, now);
        message
            .options
            .insert(option::REQUESTED_ADDRESS, lease.address.octets().to_vec());
        message
            .options
            .insert(option::SERVER_IDENTIFIER, lease.server.octets().to_vec());
        self.send(message, Destination::Broadcast, out);
        self.configuration.remembered = None;
        self.conflicts += 1;
        self.state = State::Holding;
        let wait = if self.conflicts >= MOST_CONFLICTS {
            RATE_LIMIT_INTERVAL
        } else {
            AFTER_DECLINE
        };
        self.wake_at(now + wait, out);
    }

    /// A new transaction, begun at `now`.
    fn begin(&mut self, now: Duration, random: &mut dyn Randomness) {
        let mut bytes = [0u8; 4];
        random.fill(&mut bytes);
        self.transaction = u32::from_be_bytes(bytes);
        self.began = now;
        self.broadcast = false;
        if !self.configuration.standing.is_own() {
            let mut bytes = [0u8; 8];
            random.fill(&mut bytes);
            self.order = u64::from_be_bytes(bytes);
        }
    }

    /// A message of `kind` of the transaction going, with what every message
    /// of the client carries: the client's identifier, and in a discovery or
    /// a request the seconds since the transaction began and the options
    /// asked for; on the project's own network the largest message taken,
    /// and the host name where the machine has one. A decline and a release
    /// say no seconds (RFC 2131, table 5).
    fn message(&self, kind: Kind, now: Duration) -> Message {
        let standing = &self.configuration.standing;
        let hardware = self.configuration.hardware;
        let mut message = Message::new(kind, self.transaction, hardware);
        message.options.insert(
            option::CLIENT_IDENTIFIER,
            standing.client_identifier(hardware),
        );
        if matches!(kind, Kind::Discover | Kind::Request) {
            message.seconds =
                u16::try_from(now.saturating_sub(self.began).as_secs()).unwrap_or(u16::MAX);
            message
                .options
                .insert(option::PARAMETER_REQUEST_LIST, standing.asked().to_vec());
            if standing.is_own() {
                let largest = self
                    .configuration
                    .link
                    .most_mtu
                    .saturating_sub(HEADERS)
                    .max(576);
                message
                    .options
                    .insert(option::MAXIMUM_MESSAGE_SIZE, largest.to_be_bytes().to_vec());
            }
            if let Some(name) = standing.host_name() {
                message
                    .options
                    .insert(option::HOST_NAME, name.as_bytes().to_vec());
            }
        }
        message
    }

    /// `message` sent to `to`: its options in the order of their codes on
    /// the project's own network; on a foreign one in the transaction's
    /// order, the options asked for in another of it (RFC 7844, sections 3.1
    /// and 3.6) -- one order for a transaction, as a retransmission that
    /// differed from its first would tell a randomising client apart.
    fn send(&self, mut message: Message, to: Destination, out: &mut Vec<Output>) {
        let options = &mut message.options;
        let codes: Vec<u8> = options.codes().collect();
        let own = self.configuration.standing.is_own();
        let rank = |key: u64, code: u8| {
            if own {
                u64::from(code)
            } else {
                mixed(key ^ u64::from(code))
            }
        };
        let mut order: Vec<usize> = (0..codes.len()).collect();
        order.sort_by_key(|position| rank(self.order, codes[*position]));
        options.reorder(&order);
        if !own && let Some(asked) = options.get(option::PARAMETER_REQUEST_LIST) {
            let mut asked = asked.to_vec();
            asked.sort_by_key(|code| rank(!self.order, *code));
            options.insert(option::PARAMETER_REQUEST_LIST, asked);
        }
        out.push(Output::Send { message, to });
    }

    /// Woken at `at`.
    fn wake_at(&mut self, at: Duration, out: &mut Vec<Output>) {
        self.wake = Some(at);
        out.push(Output::Wake(at));
    }
}

/// Whether `message` is from `server`, by its identifier where it names
/// one.
fn from(message: &Message, server: Ipv4Addr) -> bool {
    match message.options.server_identifier() {
        Some(Ok(identifier)) => identifier == server,
        Some(Err(_)) => false,
        None => true,
    }
}

/// The wait after the `sent`th transmission of a transaction: two seconds
/// doubling to 64, and up to a second more at random.
fn backoff(sent: u32, random: &mut dyn Randomness) -> Duration {
    FIRST_RETRANSMISSION
        .saturating_mul(1 << sent.min(5))
        .min(LONGEST_RETRANSMISSION)
        + acd::between(Duration::ZERO, RETRANSMISSION_SPREAD, random)
}

/// `value` mixed so that every bit of it moves about half of the result's:
/// `SplitMix64`'s finaliser (Steele, Lea and Flood, 2014), which orders a
/// transaction's options by a key drawn at random -- no two keys alike in
/// the order they give but by chance.
fn mixed(value: u64) -> u64 {
    let mut value = value.wrapping_add(0x9e37_79b9_7f4a_7c15);
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}
