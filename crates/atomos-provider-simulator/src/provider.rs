// SPDX-License-Identifier: Apache-2.0

//! The provider's side of its sessions, frame by frame: discovery, LCP, PAP
//! or CHAP, and IPCP until a session is up, and then the IP it carries -- and
//! the ugly cases a real one has (Q-157): it hangs up, and every session after
//! one that came up is a new one, with a new address -- a session refused
//! before IPCP is handed none, and the next is handed the same. It reads
//! and writes what it exchanges with the crate's one codec, and negotiates LCP and IPCP on the
//! one automaton of RFC 1661, as the client does: its own end of each is
//! `atomos-pppoe`'s concentrator options (roadmap M21.34).
//!
//! LCP starts on the machine's first word in a session -- as a concentrator
//! whose PPP side begins after its PADS does (rp-pppoe's `pppd`), and so
//! that a request of ours is not sent before the machine's end of the
//! session listens (measurement 0134) -- and the Restart timers run on the
//! concentrator's clock: [`Provider::deadline`] says when the next expires,
//! and [`Provider::expired`] runs it out. As RFC 1661 sections 3.3 and 3.4
//! have it, nothing but LCP is read before LCP is open, and nothing but LCP
//! and the method before the machine proved who it is.

use std::fmt;
use std::net::Ipv4Addr;
use std::sync::PoisonError;
use std::time::Instant;

use atomos_cryptography::chap as md5;
use atomos_packet::ethernet;
use atomos_pppoe::discovery::{self, Code, Tag, tag};
use atomos_pppoe::negotiation::concentrator::{AddressOptions, Addressing, Link, LinkOptions};
use atomos_pppoe::negotiation::{Event, GivenUp, Negotiator, Output, State};
use atomos_pppoe::ppp::control::{self, code};
use atomos_pppoe::ppp::{self, Method, chap, lcp, options, pap, protocol};
use atomos_pppoe::session;
use atomos_secret::SecretBox;

use crate::{BEYOND, MACHINE, PROVIDER, Proof, Refusal, Seen};

/// The concentrator's own hardware address on the machine's wire: locally
/// administered.
pub(crate) const OURS: [u8; 6] = [0x52, 0x54, 0x00, 0x00, 0x0f, 0x01];

/// The first session's id; each after it is the next, and the first again
/// after the last RFC 2516 gives a session.
pub(crate) const SESSION: session::Id = session::Id::fixed::<0x0001>();

/// The magic number its LCP says it has.
const MAGIC: [u8; 4] = *b"ATOM";

/// The name it gives itself in a CHAP challenge.
const NAME: &[u8; 11] = b"atomos-test";

/// What the provider sends where: a frame to the machine, or an IP packet the
/// session carried, for the world beyond.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Out {
    Machine(Vec<u8>),
    Beyond(Vec<u8>),
}

/// The account the provider lets in, and nobody else.
struct Account {
    name: Vec<u8>,
    password: SecretBox<[u8]>,
    /// Whether it refuses the account whatever the password -- as a
    /// provider does whose authentication server refuses it, or that locked
    /// it out.
    refusing: bool,
    /// Its verdicts on the account, in order: when each was given, and
    /// whether it let it in.
    verdicts: Vec<(Instant, bool)>,
}

impl Account {
    /// Whether the account `name` proved by `right` is let in at `now`,
    /// the verdict kept.
    fn judged(&mut self, name: &[u8], right: bool, now: Instant) -> bool {
        let taken = name == self.name.as_slice() && right && !self.refusing;
        self.verdicts.push((now, taken));
        taken
    }
}

/// The provider's side of the machine's sessions.
pub(crate) struct Provider {
    account: Account,
    /// The method the session dialled next is asked for first: what the
    /// last one settled on, or what a hang-up asked for.
    asking: Method,
    /// The methods it verifies: every one of [`crate::VERIFIED`], or PAP alone
    /// where the provider insists on it ([`Proof::PapAlone`]).
    verified: Vec<Method>,
    /// How a machine's refusal of the method is met.
    refusal: Refusal,
    seen: Seen,
    /// The session, from the machine's PADR until it ends.
    session: Option<Session>,
    /// The last session's id: the next is the one after it.
    last: Option<session::Id>,
    /// The address the last session that came up was handed, once one did:
    /// a provider's pool hands an address to a line that proved who it is
    /// alone, so a session refused before IPCP moves none.
    handed: Option<Ipv4Addr>,
    /// When the machine looked for a provider, in order: each PADI it
    /// sent, answered or not.
    looked: Vec<Instant>,
}

/// One session, and its LCP and IPCP.
struct Session {
    id: session::Id,
    /// The machine's card.
    machine: [u8; 6],
    lcp: Negotiator<LinkOptions>,
    ipcp: Negotiator<AddressOptions>,
    /// When each automaton's Restart timer expires, while it runs.
    lcp_expiry: Option<Instant>,
    ipcp_expiry: Option<Instant>,
    /// The challenge of ours a CHAP response answers, once it was sent.
    challenge: Option<(u8, [u8; 16])>,
    /// The identifier of our next challenge.
    next_challenge: u8,
    /// The machine proved who it is since LCP was last opened.
    authenticated: bool,
    /// Whether its IPCP came up: the address it offered was handed.
    came_up: bool,
    /// How the machine's refusal of the method is met.
    refusal: Refusal,
}

fn saw(seen: &Seen, what: String) {
    seen.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(what);
}

/// A method, as the provider names it: by the [`Proof`] it is, where it is
/// one, and as PPP names it otherwise.
struct Named(Method);

impl fmt::Display for Named {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match Proof::of(self.0) {
            Some(proof) => proof.fmt(formatter),
            None => self.0.fmt(formatter),
        }
    }
}

impl Provider {
    /// A provider that knows the machine by `account` and `password` and asks it
    /// to prove itself by `proof`, before any machine asked for a session.
    pub(crate) fn new(account: &str, password: SecretBox<[u8]>, proof: Proof, seen: Seen) -> Self {
        Self {
            account: Account {
                name: account.as_bytes().to_vec(),
                password,
                refusing: false,
                verdicts: Vec::new(),
            },
            asking: proof.method(),
            verified: proof.verified(),
            refusal: proof.refusal(),
            seen,
            session: None,
            last: None,
            handed: None,
            looked: Vec::new(),
        }
    }

    /// The machine's address while a session carries IP: the first
    /// session's that comes up is [`MACHINE`], and each after it the next,
    /// as a provider hands a new one when a line is dialled again.
    pub(crate) fn carrying(&self) -> Option<Ipv4Addr> {
        self.session
            .as_ref()
            .filter(|session| session.ipcp.state() == State::Opened)
            .map(|session| session.ipcp.options().handed())
    }

    /// When the next Restart timer expires, where one runs.
    pub(crate) fn deadline(&self) -> Option<Instant> {
        let session = self.session.as_ref()?;
        [session.lcp_expiry, session.ipcp_expiry]
            .into_iter()
            .flatten()
            .min()
    }

    /// What the Restart timers that expired by `now` send.
    pub(crate) fn expired(&mut self, now: Instant) -> Vec<Out> {
        let Self {
            session: Some(session),
            seen,
            ..
        } = self
        else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if session.lcp_expiry.is_some_and(|at| at <= now) {
            session.lcp_expiry = None;
            let outputs = session.lcp.expired();
            out.extend(session.lcp_outputs(outputs, seen, now));
        }
        if session.ipcp_expiry.is_some_and(|at| at <= now) {
            session.ipcp_expiry = None;
            let outputs = session.ipcp.expired();
            out.extend(session.ipcp_outputs(outputs, seen, now));
        }
        out
    }

    /// What answers `frame`, arriving at `now`: nothing, where it is not one
    /// of ours.
    pub(crate) fn answer(&mut self, frame: &[u8], now: Instant) -> Vec<Out> {
        let Ok(read) = ethernet::read(frame) else {
            return Vec::new();
        };
        match read.ethertype {
            ethernet::PPPOE_DISCOVERY => self.discovery(read.source, read.payload, now),
            ethernet::PPPOE_SESSION => self.session(read.source, read.payload, now),
            _ => Vec::new(),
        }
    }

    /// What a provider whose line is dead hears of `frame` at `now`:
    /// nothing it answers, but what it was is seen -- the machine looking
    /// for it again, which is kept with its time, or asking whether it is
    /// still there.
    pub(crate) fn unheard(&mut self, frame: &[u8], now: Instant) {
        let Ok(read) = ethernet::read(frame) else {
            return;
        };
        let what = match read.ethertype {
            ethernet::PPPOE_DISCOVERY => {
                match discovery::read(read.payload).map(|packet| packet.code) {
                    Ok(Code::Initiation) => {
                        self.looked.push(now);
                        Code::Initiation.word()
                    }
                    Ok(code @ (Code::Request | Code::Termination)) => code.word(),
                    _ => return,
                }
            }
            ethernet::PPPOE_SESSION => match lcp_code(read.payload) {
                Some(code::ECHO_REQUEST) => "LCP echo",
                Some(code::TERMINATE_REQUEST) => "LCP terminate",
                _ => return,
            },
            _ => return,
        };
        let line = format!("unanswered: {what}");
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        if seen.last() != Some(&line) {
            seen.push(line);
        }
    }

    /// The account refused from now on whatever its password, or let in
    /// again with it, as `refusing` says.
    pub(crate) fn refuse(&mut self, refusing: bool) {
        self.account.refusing = refusing;
    }

    /// Its verdicts on the account so far, in order: when each was given,
    /// and whether it let it in.
    pub(crate) fn verdicts(&self) -> &[(Instant, bool)] {
        &self.account.verdicts
    }

    /// When the machine looked for a provider so far, in order: each PADI
    /// it sent, answered or not.
    pub(crate) fn looked(&self) -> &[Instant] {
        &self.looked
    }

    /// The provider ends the session, as one does at night or when its line
    /// is cut: LCP told, then the session ended. Nothing where none is up.
    /// The session dialled next is asked to prove itself by `asking` first,
    /// and held to it as `asking` holds a machine, where it is given -- as a
    /// provider whose methods changed does -- and by what this one settled
    /// on otherwise.
    pub(crate) fn hang_up(&mut self, asking: Option<Proof>) -> Vec<Vec<u8>> {
        let ended = self.end();
        if let Some(asking) = asking {
            self.asking = asking.method();
            self.verified = asking.verified();
            self.refusal = asking.refusal();
        }
        let Some(mut session) = ended else {
            return Vec::new();
        };
        saw(&self.seen, format!("hung up session {}", session.id.get()));
        let mut frames: Vec<Vec<u8>> = session
            .lcp
            .event(Event::Close)
            .into_iter()
            .filter_map(|output| match output {
                Output::Send(packet) => Some(session.frame(protocol::LCP, &packet)),
                _ => None,
            })
            .collect();
        frames.push(discovery_frame(
            session.machine,
            Code::Termination,
            session.id.get(),
            &[],
        ));
        frames
    }

    /// The session ended, where one was: the method it settled on is what
    /// the next is asked for first.
    fn end(&mut self) -> Option<Session> {
        let session = self.session.take()?;
        self.asking = session.lcp.options().asked();
        if session.came_up {
            self.handed = Some(session.ipcp.options().handed());
        }
        Some(session)
    }

    /// An IP packet from the world beyond, as the session carries it to the
    /// machine: none while the session is not up.
    pub(crate) fn carried(&self, packet: &[u8]) -> Option<Vec<u8>> {
        let session = self
            .session
            .as_ref()
            .filter(|session| session.ipcp.state() == State::Opened)?;
        Some(session.frame(protocol::IPV4, packet))
    }

    fn discovery(&mut self, source: [u8; 6], payload: &[u8], now: Instant) -> Vec<Out> {
        let Ok(asked) = discovery::read(payload) else {
            return Vec::new();
        };
        // The service asked for and the client's own tag, echoed as asked.
        let echoed: Vec<Tag<'_>> = asked
            .tags
            .iter()
            .filter(|tag| matches!(tag.kind, tag::SERVICE_NAME | tag::HOST_UNIQ))
            .copied()
            .collect();
        match asked.code {
            Code::Initiation => {
                self.looked.push(now);
                saw(&self.seen, "PADI".to_owned());
                let mut answer = vec![Tag {
                    kind: tag::AC_NAME,
                    value: NAME,
                }];
                answer.extend(echoed);
                vec![Out::Machine(discovery_frame(
                    source,
                    Code::Offer,
                    0,
                    &answer,
                ))]
            }
            Code::Request => {
                // A new session each time, as a provider's sessions are.
                let id = self
                    .last
                    .and_then(|last| session::Id::new(last.get().wrapping_add(1)))
                    .unwrap_or(SESSION);
                saw(&self.seen, format!("PADR: session {}", id.get()));
                self.end();
                self.last = Some(id);
                let handed = self.handed.map_or(MACHINE, |last| {
                    Ipv4Addr::from(u32::from(last).saturating_add(1))
                });
                let mut session = Session::new(id, source, (self.link(), handed), self.refusal);
                let mut out = vec![Out::Machine(discovery_frame(
                    source,
                    Code::Confirmation,
                    id.get(),
                    &echoed,
                ))];
                out.extend(session.wanted(&self.seen, now));
                self.session = Some(session);
                out
            }
            Code::Termination
                if self.session.as_ref().map(|session| session.id.get()) == Some(asked.session) =>
            {
                saw(&self.seen, "PADT".to_owned());
                self.end();
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    /// What a session's LCP asks for: the method of [`Provider::asking`]
    /// first, and those of [`Provider::verified`] verified.
    fn link(&self) -> Link {
        Link {
            method: self.asking,
            verified: self.verified.clone(),
            mru: None,
            payload: lcp::PPPOE_MRU,
            magic: u32::from_be_bytes(MAGIC),
        }
    }

    fn session(&mut self, source: [u8; 6], payload: &[u8], now: Instant) -> Vec<Out> {
        let Ok(packet) = session::read(payload) else {
            return Vec::new();
        };
        let Self {
            account,
            seen,
            session: Some(session),
            ..
        } = self
        else {
            return Vec::new();
        };
        if packet.session != session.id {
            return Vec::new();
        }
        let Ok(ppp::Packet {
            protocol,
            information,
        }) = ppp::read(packet.ppp)
        else {
            return Vec::new();
        };
        let opened = session.lcp.state() == State::Opened;
        match protocol {
            protocol::LCP => session.lcp(information, seen, now),
            // Nothing but LCP before LCP is open (RFC 1661 section 3.3).
            _ if !opened => Vec::new(),
            protocol::PAP => session.pap(information, account, seen, now),
            protocol::CHAP => session.chap(information, account, seen, now),
            // Nothing but LCP and the method before the machine proved who
            // it is (RFC 1661 section 3.4).
            _ if !session.authenticated => Vec::new(),
            protocol::IPV4 => {
                let carrying = session.ipcp.state() == State::Opened;
                if carrying && session.machine == source {
                    vec![Out::Beyond(information.to_vec())]
                } else {
                    Vec::new()
                }
            }
            protocol::IPCP => session.ipcp(information, seen, now),
            // IPv6, compression, anything else: not here.
            other => {
                let mut rejected = other.number().to_be_bytes().to_vec();
                rejected.extend(information);
                // What the machine receives, less the Protocol-Reject's own
                // header (RFC 1661 section 5.7).
                rejected.truncate(usize::from(session.lcp.options().mtu()).saturating_sub(4));
                let identifier = session.lcp.identifier();
                let reject = control::write(code::PROTOCOL_REJECT, identifier, &rejected);
                vec![Out::Machine(session.frame(protocol::LCP, &reject))]
            }
        }
    }
}

impl Session {
    /// A session `id` with the machine at `machine`, its LCP to negotiate
    /// on `link` and wanted -- begun when the machine first speaks it --
    /// and its IPCP wanted once the machine proved who it is, offering it
    /// `handed`.
    fn new(
        id: session::Id,
        machine: [u8; 6],
        (link, handed): (Link, Ipv4Addr),
        refusal: Refusal,
    ) -> Self {
        Self {
            id,
            machine,
            lcp: Negotiator::new(LinkOptions::new(link)),
            ipcp: Negotiator::new(AddressOptions::new(Addressing {
                local: PROVIDER,
                handed,
                name_servers: [Some(BEYOND), Some(BEYOND)],
            })),
            lcp_expiry: None,
            ipcp_expiry: None,
            challenge: None,
            next_challenge: 1,
            authenticated: false,
            came_up: false,
            refusal,
        }
    }

    /// LCP and IPCP wanted, at `now`, their lower layers not up yet: what
    /// they send.
    fn wanted(&mut self, seen: &Seen, now: Instant) -> Vec<Out> {
        let outputs = self.lcp.event(Event::Open);
        let mut out = self.lcp_outputs(outputs, seen, now);
        let outputs = self.ipcp.event(Event::Open);
        out.extend(self.ipcp_outputs(outputs, seen, now));
        out
    }

    /// The PPP packet `packet` of `protocol`, in a frame of this session.
    fn frame(&self, protocol: ppp::Protocol, packet: &[u8]) -> Vec<u8> {
        session_frame(self.machine, self.id, &ppp::write(protocol, packet))
    }

    /// The machine's LCP packet `information`, arriving at `now`, and what
    /// answers it.
    fn lcp(&mut self, information: &[u8], seen: &Seen, now: Instant) -> Vec<Out> {
        let Ok(packet) = control::read(information) else {
            return Vec::new();
        };
        // The machine speaks LCP in the session: it listens there.
        let mut out = Vec::new();
        if self.lcp.state() == State::Starting {
            let outputs = self.lcp.event(Event::Up);
            out.extend(self.lcp_outputs(outputs, seen, now));
        }
        let opened = self.lcp.state() == State::Opened;
        let outputs = match packet.code {
            code::CONFIGURE_REQUEST => {
                saw(seen, "LCP request".to_owned());
                self.lcp.receive(packet, false)
            }
            code::CONFIGURE_ACK => {
                let before = self.lcp.state();
                let outputs = self.lcp.receive(packet, false);
                if self.lcp.state() != before {
                    saw(seen, "LCP acknowledged".to_owned());
                    let options = self.lcp.options();
                    if let Some(agreed) =
                        options.method().filter(|agreed| !options.verifies(*agreed))
                    {
                        // What the machine must never do: nothing follows,
                        // and the session never comes up.
                        saw(
                            seen,
                            format!("LCP: the machine agreed to {}", Named(agreed)),
                        );
                    }
                }
                outputs
            }
            code::CONFIGURE_NAK => {
                let before = self.lcp.options().asked();
                let outputs = self.lcp.receive(packet, false);
                self.naked(packet.data, before, &outputs, seen);
                outputs
            }
            // A concentrator of [`Refusal::Unanswered`]: the machine's
            // Reject of the method is answered by nothing, and its request
            // goes again on the Restart timer until LCP gives up.
            code::CONFIGURE_REJECT
                if self.refusal == Refusal::Unanswered && rejects_the_method(packet.data) =>
            {
                let asked = self.lcp.options().asked();
                saw(
                    seen,
                    format!("LCP: the Reject of {} unanswered", Named(asked)),
                );
                return out;
            }
            code::TERMINATE_REQUEST => {
                saw(seen, "LCP terminated".to_owned());
                self.lcp.receive(packet, false)
            }
            code::ECHO_REQUEST if opened => {
                let mut data = self.lcp.options().magic().to_be_bytes().to_vec();
                data.extend(packet.data.get(4..).unwrap_or_default());
                let reply = control::write(code::ECHO_REPLY, packet.identifier, &data);
                // The reply, where the automaton asks for one.
                let replies = self.lcp.echo();
                out.extend(
                    replies
                        .into_iter()
                        .filter(|output| *output == Output::EchoReply)
                        .map(|_| Out::Machine(self.frame(protocol::LCP, &reply))),
                );
                Vec::new()
            }
            code::ECHO_REPLY | code::DISCARD_REQUEST if opened => self.lcp.echo(),
            // A protocol of ours the machine does not speak: its layer ends
            // (RFC 1661 section 5.7), as the client ends its own.
            code::PROTOCOL_REJECT if opened => {
                let rejected = packet
                    .data
                    .first_chunk::<2>()
                    .and_then(|bytes| ppp::Protocol::new(u16::from_be_bytes(*bytes)));
                match rejected {
                    Some(protocol::IPCP) => {
                        let outputs = self.ipcp.reject(true);
                        out.extend(self.ipcp_outputs(outputs, seen, now));
                        Vec::new()
                    }
                    Some(protocol::LCP | protocol::PAP | protocol::CHAP) => self.lcp.reject(true),
                    _ => Vec::new(),
                }
            }
            // LCP's own codes outside the automaton's, outside Opened or
            // with nothing to do here: the machine listens all the same.
            code::PROTOCOL_REJECT
            | code::ECHO_REQUEST
            | code::ECHO_REPLY
            | code::DISCARD_REQUEST
            | code::IDENTIFICATION
            | code::TIME_REMAINING => {
                self.lcp.heard();
                Vec::new()
            }
            _ => self.lcp.receive(packet, false),
        };
        out.extend(self.lcp_outputs(outputs, seen, now));
        out
    }

    /// What the machine's Configure-Nak of our request, which asked for
    /// `before` and suggested the options `naked`, is said as, where the
    /// automaton took it -- `outputs`, a request again or the negotiation
    /// given up: the method declined, and -- where a request follows --
    /// the one asked for instead or again.
    fn naked(&self, naked: &[u8], before: Method, outputs: &[Output], seen: &Seen) {
        if outputs.is_empty() {
            // Not taken: no answer to our last request.
            return;
        }
        let again = outputs
            .iter()
            .any(|output| matches!(output, Output::Send(_)));
        let suggestion = options::read(naked).ok().and_then(|suggested| {
            suggested
                .iter()
                .find(|option| option.kind == lcp::AUTHENTICATION)
                .map(|option| Method::of(option.value.slice()))
        });
        let Some(suggested) = suggestion else {
            return saw(seen, "LCP Configure-Nak without the method".to_owned());
        };
        let options = self.lcp.options();
        if !options.verifies(before) {
            saw(seen, format!("LCP declined {}", Named(before)));
        }
        let after = options.asked();
        // Given up, nothing more is asked for.
        if again && after == before {
            saw(seen, format!("LCP asked for {} again", Named(after)));
        } else if again && suggested == Some(after) {
            saw(seen, format!("LCP asked for {} instead", Named(after)));
        }
    }

    /// What LCP's automaton asked for, done at `now`.
    fn lcp_outputs(&mut self, outputs: Vec<Output>, seen: &Seen, now: Instant) -> Vec<Out> {
        let mut out = Vec::new();
        let mut up = false;
        for output in outputs {
            match output {
                Output::Send(packet) => out.push(Out::Machine(self.frame(protocol::LCP, &packet))),
                Output::Arm(period) => self.lcp_expiry = Some(now + period),
                Output::Disarm => self.lcp_expiry = None,
                // Once the rest is done: what the layer's being up starts
                // -- a Close and its timer -- outlasts the Disarm that
                // follows Up in the same outputs.
                Output::Up => up = true,
                Output::Down => out.extend(self.lcp_down(seen, now)),
                Output::Finished => {
                    if let Some(why) = self.lcp.given_up() {
                        saw(seen, format!("LCP given up: {}", given_up(why)));
                    }
                }
                Output::Started | Output::EchoReply => {}
            }
        }
        if up {
            out.extend(self.lcp_up(seen, now));
        }
        out
    }

    /// LCP is open: the method agreed is run -- a challenge, where it is
    /// CHAP -- and a machine that refused to prove who it is is let go, as
    /// pppd lets go of a peer that refused to authenticate.
    fn lcp_up(&mut self, seen: &Seen, now: Instant) -> Vec<Out> {
        // A Protocol- or Code-Reject quotes no more than the machine
        // receives (RFC 1661 sections 5.6 and 5.7).
        let mtu = self.lcp.options().mtu();
        self.lcp.set_peer_mru(mtu);
        self.ipcp.set_peer_mru(mtu);
        match self.lcp.options().method() {
            None => {
                let asked = self.lcp.options().asked();
                saw(seen, format!("LCP refused {}", Named(asked)));
                let outputs = self.lcp.event(Event::Close);
                self.lcp_outputs(outputs, seen, now)
            }
            Some(Method::ChapMd5) if self.lcp.options().verifies(Method::ChapMd5) => {
                self.challenged(seen).into_iter().collect()
            }
            Some(_) => Vec::new(),
        }
    }

    /// LCP left Opened: the networks go down with it, and the machine is to
    /// prove who it is again.
    fn lcp_down(&mut self, seen: &Seen, now: Instant) -> Vec<Out> {
        self.challenge = None;
        self.authenticated = false;
        let outputs = self.ipcp.event(Event::Down);
        self.ipcp_outputs(outputs, seen, now)
    }

    /// The challenge: once LCP is open, where the machine proves who it is
    /// by CHAP.
    fn challenged(&mut self, seen: &Seen) -> Option<Out> {
        let mut value = [0_u8; 16];
        // A challenge nobody could have known: a provider's are random.
        atomos_cryptography::random::public(&mut value).ok()?;
        let data = chap::write(chap::Value::fixed(&value), chap::Name::fixed(NAME));
        let id = self.next_challenge;
        self.next_challenge = self.next_challenge.wrapping_add(1);
        let packet = control::write(chap::code::CHALLENGE, id, &data);
        self.challenge = Some((id, value));
        saw(seen, "CHAP challenged".to_owned());
        Some(Out::Machine(self.frame(protocol::CHAP, &packet)))
    }

    /// The answer to the machine's PAP request: in, with the account and the
    /// password it was told, where PAP was agreed -- and out with anything
    /// else.
    fn pap(
        &mut self,
        information: &[u8],
        account: &mut Account,
        seen: &Seen,
        now: Instant,
    ) -> Vec<Out> {
        let Ok(packet) = control::read(information) else {
            return Vec::new();
        };
        if packet.code != pap::code::REQUEST {
            return Vec::new();
        }
        let (name, password) = pap::read(packet.data).map_or((&b""[..], &b""[..]), |request| {
            (request.account.slice(), request.password.slice())
        });
        let right = self.lcp.options().method() == Some(Method::Pap)
            && self.lcp.options().verifies(Method::Pap)
            && atomos_cryptography::secret::equal(password, account.password.expose_secret());
        if account.judged(name, right, now) {
            saw(seen, "PAP accepted".to_owned());
            let ack = control::write(
                pap::code::ACK,
                packet.identifier,
                &pap::write_message(pap::Field::fixed(b"welcome")),
            );
            return self.accepted(&ack, protocol::PAP, seen, now);
        }
        saw(
            seen,
            format!(
                "PAP refused: account {:?}, a password of {} bytes",
                String::from_utf8_lossy(name),
                password.len()
            ),
        );
        let nak = control::write(
            pap::code::NAK,
            packet.identifier,
            &pap::write_message(pap::Field::fixed(b"wrong")),
        );
        vec![Out::Machine(self.frame(protocol::PAP, &nak))]
    }

    /// The answer to the machine's CHAP response: in, where it is the
    /// account's and the MD5 of the identifier, the password and the
    /// challenge -- as RFC 1994 hashes them -- and out with anything else.
    fn chap(
        &mut self,
        information: &[u8],
        account: &mut Account,
        seen: &Seen,
        now: Instant,
    ) -> Vec<Out> {
        let Ok(packet) = control::read(information) else {
            return Vec::new();
        };
        if packet.code != chap::code::RESPONSE {
            return Vec::new();
        }
        let (value, name) = chap::read(packet.data).map_or((&b""[..], &b""[..]), |exchange| {
            (exchange.value.slice(), exchange.name)
        });
        let right = self
            .challenge
            .filter(|(challenged, _)| *challenged == packet.identifier)
            .is_some_and(|(_, challenge)| {
                md5::verified(packet.identifier, &account.password, &challenge, value)
                    .unwrap_or(false)
            });
        if account.judged(name, right, now) {
            saw(seen, "CHAP accepted".to_owned());
            let success = control::write(chap::code::SUCCESS, packet.identifier, b"welcome");
            return self.accepted(&success, protocol::CHAP, seen, now);
        }
        saw(
            seen,
            format!("CHAP refused: account {:?}", String::from_utf8_lossy(name)),
        );
        let failure = control::write(chap::code::FAILURE, packet.identifier, b"wrong");
        vec![Out::Machine(self.frame(protocol::CHAP, &failure))]
    }

    /// In: `said` sent in `protocol`, and IPCP begun -- our request with it.
    fn accepted(
        &mut self,
        said: &[u8],
        protocol: ppp::Protocol,
        seen: &Seen,
        now: Instant,
    ) -> Vec<Out> {
        self.authenticated = true;
        let mut out = vec![Out::Machine(self.frame(protocol, said))];
        let outputs = self.ipcp.event(Event::Up);
        out.extend(self.ipcp_outputs(outputs, seen, now));
        out
    }

    /// The machine's IPCP packet `information`, and what answers it.
    fn ipcp(&mut self, information: &[u8], seen: &Seen, now: Instant) -> Vec<Out> {
        let Ok(packet) = control::read(information) else {
            return Vec::new();
        };
        let before = self.ipcp.state();
        let outputs = self.ipcp.receive(packet, false);
        if packet.code == code::CONFIGURE_ACK && self.ipcp.state() != before {
            saw(seen, "IPCP acknowledged".to_owned());
        }
        self.ipcp_outputs(outputs, seen, now)
    }

    /// What IPCP's automaton asked for, done at `now`.
    fn ipcp_outputs(&mut self, outputs: Vec<Output>, seen: &Seen, now: Instant) -> Vec<Out> {
        let mut out = Vec::new();
        for output in outputs {
            match output {
                Output::Send(packet) => {
                    out.push(Out::Machine(self.frame(protocol::IPCP, &packet)));
                }
                Output::Arm(period) => self.ipcp_expiry = Some(now + period),
                Output::Disarm => self.ipcp_expiry = None,
                Output::Up => {
                    self.came_up = true;
                    saw(
                        seen,
                        format!("IPCP up, the machine at {}", self.ipcp.options().handed()),
                    );
                }
                Output::Finished => {
                    if let Some(why) = self.ipcp.given_up() {
                        saw(seen, format!("IPCP given up: {}", given_up(why)));
                    }
                }
                Output::Down | Output::Started | Output::EchoReply => {}
            }
        }
        out
    }
}

/// Why a negotiation was given up, said.
fn given_up(why: GivenUp) -> &'static str {
    match why {
        GivenUp::Unanswered => "the machine answered no request",
        GivenUp::Unconverged => "the machine and the provider never agreed",
        GivenUp::Rejected => "the machine rejected the protocol",
    }
}

/// The LCP code of the session packet `payload`, where it carries one.
fn lcp_code(payload: &[u8]) -> Option<control::Code> {
    let packet = session::read(payload).ok()?;
    let ppp = ppp::read(packet.ppp).ok()?;
    (ppp.protocol == protocol::LCP).then_some(())?;
    control::read(ppp.information)
        .ok()
        .map(|packet| packet.code)
}

fn discovery_frame(to: [u8; 6], code: Code, session: u16, answer: &[Tag<'_>]) -> Vec<u8> {
    ethernet::write(
        to,
        OURS,
        ethernet::PPPOE_DISCOVERY,
        &discovery::write(code, session, answer),
    )
}

/// A PPP packet in `session`.
fn session_frame(to: [u8; 6], session: session::Id, ppp: &[u8]) -> Vec<u8> {
    ethernet::write(
        to,
        OURS,
        ethernet::PPPOE_SESSION,
        &session::write(session, ppp),
    )
}

/// Whether a Configure-Reject's `refused` options name the method.
fn rejects_the_method(refused: &[u8]) -> bool {
    options::read(refused).is_ok_and(|refused| {
        refused
            .iter()
            .any(|option| option.kind == lcp::AUTHENTICATION)
    })
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::{Duration, Instant};

    use atomos_cryptography::chap as md5;
    use atomos_packet::ethernet;
    use atomos_pppoe::discovery::{self, Code, Tag, tag};
    use atomos_pppoe::negotiation::{MAX_CONFIGURE, MOST_EXCHANGES, RESTART};
    use atomos_pppoe::ppp::control::Code as ControlCode;
    use atomos_pppoe::ppp::control::code::{
        CODE_REJECT, CONFIGURE_ACK, CONFIGURE_NAK, CONFIGURE_REJECT, CONFIGURE_REQUEST,
        DISCARD_REQUEST, ECHO_REPLY, ECHO_REQUEST, IDENTIFICATION, PROTOCOL_REJECT, TERMINATE_ACK,
        TERMINATE_REQUEST,
    };
    use atomos_pppoe::ppp::protocol::{CHAP, IPCP, IPV4, IPV6CP, LCP, PAP};
    use atomos_pppoe::ppp::{Method, Protocol, chap, control, pap};
    use atomos_pppoe::{ppp, session};
    use atomos_secret::SecretBox;

    use super::{MAGIC, NAME, Named, OURS, Out, Provider, SESSION};
    use crate::{BEYOND, MACHINE, PROVIDER, Proof, Refusal, Seen};

    /// The crate's codec of options, as the tests write them: a value's
    /// bytes, within an option's bounds.
    mod codec {
        pub(super) use atomos_pppoe::ppp::options::read;

        pub(super) fn write(kind: u8, value: &[u8]) -> Vec<u8> {
            atomos_pppoe::ppp::options::write(
                kind,
                atomos_pppoe::ppp::options::Value::new(value).expect("an option's value"),
            )
        }
    }

    /// `method`'s value, as the option that names it carries it.
    fn value(method: Method) -> Vec<u8> {
        method.value().borrowed().slice().to_vec()
    }
    /// The machine's card.
    const CARD: [u8; 6] = [0x52, 0x54, 0x00, 0x00, 0x03, 0x01];

    const PASSWORD: &[u8] = b"the ISP's password";

    /// A control packet the provider sent the machine: its protocol, code,
    /// identifier and data.
    type Control = (Protocol, ControlCode, u8, Vec<u8>);

    /// A discovery packet the provider sent the machine: its code, session
    /// and tags.
    type Discovered = (Code, u16, Vec<(u16, Vec<u8>)>);

    /// A provider, the machine's side of its wire, and the provider's
    /// clock, which a test moves on.
    struct Line {
        provider: Provider,
        now: Instant,
        /// The session the machine's frames are in.
        session: session::Id,
    }

    impl Line {
        fn new(proof: Proof) -> Self {
            Self {
                provider: Provider::new(
                    "atomos",
                    SecretBox::new(Box::from(PASSWORD)),
                    proof,
                    Seen::default(),
                ),
                now: Instant::now(),
                session: SESSION,
            }
        }

        fn seen(&self) -> Vec<String> {
            self.provider
                .seen
                .lock()
                .map_or_default(|seen| seen.clone())
        }

        /// What the provider answers `frame` with, now.
        fn frame(&mut self, frame: &[u8]) -> Vec<Out> {
            self.provider.answer(frame, self.now)
        }

        /// A discovery packet of the machine's, and the discovery packets
        /// that answer it: code, session and tags.
        fn discovery(&mut self, code: Code, session: u16, tags: &[Tag<'_>]) -> Vec<Discovered> {
            let payload = discovery::write(code, session, tags);
            let frame = ethernet::write(OURS, CARD, ethernet::PPPOE_DISCOVERY, &payload);
            to_machine(self.frame(&frame))
                .iter()
                .filter_map(|frame| {
                    let read = ethernet::read(frame).ok()?;
                    assert_eq!(read.destination, CARD);
                    let packet = discovery::read(read.payload).ok()?;
                    let tags = packet
                        .tags
                        .iter()
                        .map(|tag| (tag.kind, tag.value.to_vec()))
                        .collect();
                    Some((packet.code, packet.session, tags))
                })
                .collect()
        }

        /// A session asked for: its id, which the machine's frames are in
        /// from now on.
        fn dial(&mut self) -> session::Id {
            let confirmed = self.discovery(Code::Request, 0, &[]);
            assert_eq!(confirmed.len(), 1, "a PADS alone: {confirmed:?}");
            assert_eq!(confirmed[0].0, Code::Confirmation);
            self.session = session::Id::new(confirmed[0].1).expect("a session's identifier");
            self.session
        }

        /// The PPP packet `ppp` of the machine's, in its session.
        fn ppp(&mut self, ppp: &[u8]) -> Vec<Out> {
            let frame = ethernet::write(
                OURS,
                CARD,
                ethernet::PPPOE_SESSION,
                &session::write(self.session, ppp),
            );
            self.frame(&frame)
        }

        /// A control packet of the machine's, and the control packets that
        /// answer it.
        fn send(
            &mut self,
            protocol: Protocol,
            code: ControlCode,
            id: u8,
            data: &[u8],
        ) -> Vec<Control> {
            let out = self.ppp(&ppp::write(protocol, &control::write(code, id, data)));
            controls(self.session, out)
        }

        /// The clock moved on `by`: what the timers that expired send.
        fn pass(&mut self, by: Duration) -> Vec<Control> {
            self.now += by;
            let out = self.provider.expired(self.now);
            controls(self.session, out)
        }

        /// LCP begun by the machine's request: the provider's own, which it
        /// returns, and its Ack of the machine's.
        fn begun(&mut self) -> Control {
            let sent = self.send(LCP, CONFIGURE_REQUEST, 1, &machine_s());
            assert_eq!(sent.len(), 2, "{sent:?}");
            assert_eq!(sent[1], (LCP, CONFIGURE_ACK, 1, machine_s()));
            assert_eq!((sent[0].0, sent[0].1), (LCP, CONFIGURE_REQUEST));
            sent[0].clone()
        }

        /// The provider's request `asked` acknowledged: what follows.
        fn acknowledge(&mut self, asked: &Control) -> Vec<Control> {
            self.send(asked.0, CONFIGURE_ACK, asked.2, &asked.3)
        }

        /// A session up by PAP, IPCP open: what the provider's IPCP asked
        /// for.
        fn up(&mut self) -> Control {
            self.dial();
            let asked = self.begun();
            assert_eq!(self.acknowledge(&asked), []);
            let accepted = self.send(
                PAP,
                pap::code::REQUEST,
                3,
                &pap_request(b"atomos", PASSWORD),
            );
            assert_eq!((accepted[0].0, accepted[0].1), (PAP, pap::code::ACK));
            let told = accepted[1].clone();
            assert_eq!(self.acknowledge(&told), []);
            let taken = self.send(IPCP, CONFIGURE_REQUEST, 6, &asked_for(self.handed()));
            assert_eq!(taken, [(IPCP, CONFIGURE_ACK, 6, asked_for(self.handed()))]);
            told
        }

        /// The address the session offers the machine.
        fn handed(&self) -> Ipv4Addr {
            self.provider
                .session
                .as_ref()
                .map_or(MACHINE, |session| session.ipcp.options().handed())
        }
    }

    /// The machine's LCP request: a magic number of its own.
    fn machine_s() -> Vec<u8> {
        codec::write(5, &[1, 2, 3, 4])
    }

    /// The frames among `out` that go to the machine.
    fn to_machine(out: Vec<Out>) -> Vec<Vec<u8>> {
        out.into_iter()
            .filter_map(|out| match out {
                Out::Machine(frame) => Some(frame),
                Out::Beyond(_) => None,
            })
            .collect()
    }

    /// The control packets among `out` to the machine, each in `session`.
    fn controls(session: session::Id, out: Vec<Out>) -> Vec<Control> {
        to_machine(out)
            .iter()
            .filter_map(|frame| {
                let read = ethernet::read(frame).ok()?;
                assert_eq!((read.destination, read.source), (CARD, OURS));
                (read.ethertype == ethernet::PPPOE_SESSION).then_some(())?;
                let packet = session::read(read.payload).ok()?;
                assert_eq!(packet.session, session);
                let ppp = ppp::read(packet.ppp).ok()?;
                let control = control::read(ppp.information).ok()?;
                Some((
                    ppp.protocol,
                    control.code,
                    control.identifier,
                    control.data.to_vec(),
                ))
            })
            .collect()
    }

    /// The options `data` lists: type and value.
    fn options(data: &[u8]) -> Vec<(u8, Vec<u8>)> {
        codec::read(data)
            .expect("options")
            .into_iter()
            .map(|option| (option.kind, option.value.slice().to_vec()))
            .collect()
    }

    /// A PAP request's data: the account and the password, each after its
    /// length (RFC 1334 section 2.2.1).
    fn pap_request(account: &[u8], password: &[u8]) -> Vec<u8> {
        let mut data = vec![u8::try_from(account.len()).expect("short")];
        data.extend(account);
        data.push(u8::try_from(password.len()).expect("short"));
        data.extend(password);
        data
    }

    /// What the machine asks for by IPCP once it knows: `address`, and the
    /// world beyond as its name servers.
    fn asked_for(address: Ipv4Addr) -> Vec<u8> {
        [
            codec::write(3, &address.octets()),
            codec::write(129, &BEYOND.octets()),
            codec::write(131, &BEYOND.octets()),
        ]
        .concat()
    }

    /// The method option asking for `method`.
    fn method(method: Method) -> Vec<u8> {
        codec::write(3, &value(method))
    }

    /// Verifies: REQ-PPPOE-10. Technique: state-transition. Oracle: specification.
    /// Discovery offers the service asked for and confirms a new session each
    /// time, echoing the machine's own tag. Its inputs: state transition (PADI,
    /// PADR, PADR again); decided by RFC 2516 sections 5.2 and 5.4; asked by
    /// RFC 2516 section 5.
    #[test]
    fn discovery_offers_and_confirms_a_new_session_each_time_echoing_what_the_machine_sent() {
        let mut line = Line::new(Proof::Pap);
        let asked = [
            Tag {
                kind: tag::SERVICE_NAME,
                value: b"",
            },
            Tag {
                kind: tag::HOST_UNIQ,
                value: b"\x01\x02",
            },
        ];
        let offered = line.discovery(Code::Initiation, 0, &asked);
        assert_eq!(offered.len(), 1);
        let (code, session, tags) = &offered[0];
        assert_eq!((*code, *session), (Code::Offer, 0));
        for wanted in [
            (tag::AC_NAME, NAME.to_vec()),
            (tag::SERVICE_NAME, Vec::new()),
            (tag::HOST_UNIQ, vec![1, 2]),
        ] {
            assert!(tags.contains(&wanted), "{wanted:?} in {tags:?}");
        }
        // Confirmed, and nothing of PPP yet: LCP waits for the machine.
        let confirmed = line.discovery(Code::Request, 0, &asked);
        assert_eq!(confirmed[0].0, Code::Confirmation);
        assert_eq!(confirmed[0].1, SESSION.get());
        assert!(confirmed[0].2.contains(&(tag::HOST_UNIQ, vec![1, 2])));
        assert_eq!(confirmed.len(), 1);
        assert_eq!(line.provider.deadline(), None);
        let again = line.discovery(Code::Request, 0, &[]);
        assert_eq!(again[0].1, SESSION.get() + 1);
        assert_eq!(line.seen(), ["PADI", "PADR: session 1", "PADR: session 2"]);
    }

    /// Verifies: REQ-PPPOE-10. Technique: boundary. Oracle: specification.
    /// After the last identifier that names a session, 0xfffe, the next is
    /// the first again, never the 0xffff RFC 2516 section 4 reserves.
    #[test]
    fn the_session_after_the_last_identifier_is_the_first_again() {
        let mut line = Line::new(Proof::Pap);
        line.provider.last = Some(session::Id::fixed::<0xfffd>());
        for expected in [0xfffe, SESSION.get()] {
            let confirmed = line.discovery(Code::Request, 0, &[]);
            assert_eq!(confirmed[0].1, expected);
        }
    }

    /// Verifies: REQ-PPPOE-7, REQ-PPPOE-1. Technique: state-transition. Oracle: specification.
    /// LCP begins when the machine first speaks it in the session, and the
    /// concentrator's request asks for the method and its magic number. Its
    /// inputs: state transition (Starting, Req-Sent, Ack-Sent, Opened); decided
    /// by RFC 1661 sections 4.1 and 6; asked by M21.34, measurement 0134.
    #[test]
    fn lcp_begins_on_the_machine_s_first_word_and_asks_for_the_method_with_a_magic_number() {
        let mut line = Line::new(Proof::Pap);
        line.dial();
        let asked = line.begun();
        assert_eq!(
            options(&asked.3),
            [
                (3, PAP.number().to_be_bytes().to_vec()),
                (5, MAGIC.to_vec())
            ]
        );
        assert_eq!(line.provider.deadline(), Some(line.now + RESTART));
        // Acknowledged: open, the timer stopped, no challenge where PAP
        // proves who the machine is.
        assert_eq!(line.acknowledge(&asked), []);
        assert_eq!(line.provider.deadline(), None);
        // An Ack of a request answered already changes nothing.
        assert_eq!(line.acknowledge(&asked), []);
        assert_eq!(
            line.seen()[1..],
            ["LCP request".to_owned(), "LCP acknowledged".to_owned()]
        );
    }

    /// Verifies: REQ-PPPOE-10. Technique: boundary. Oracle: specification.
    /// An unanswered request is sent again when the Restart timer expires, and
    /// not before, and the negotiation is given up after Max-Configure of them.
    /// Its inputs: boundary (the request's instant and one before the
    /// expiry, the expiry, the last request); decided by RFC 1661 section 4.6; asked by RFC 1661
    /// section 4.6.
    #[test]
    fn an_unanswered_request_is_sent_again_on_the_timer_and_given_up_after_max_configure() {
        let mut line = Line::new(Proof::Chap);
        line.dial();
        // The machine's Echo-Request is its first word: LCP begins, and the
        // echo itself goes unanswered outside Opened.
        let begun = line.send(LCP, ECHO_REQUEST, 1, &[1, 2, 3, 4]);
        assert_eq!(begun.len(), 1);
        let asked = begun[0].clone();
        assert_eq!(asked.1, CONFIGURE_REQUEST);
        assert_eq!(line.provider.deadline(), Some(line.now + RESTART));
        assert_eq!(line.provider.expired(line.now), []);
        assert_eq!(line.provider.expired(line.now + RESTART / 2), []);
        let mut requests: u8 = 1;
        loop {
            let sent = line.pass(RESTART);
            if sent.is_empty() {
                break;
            }
            assert_eq!(
                sent,
                [(LCP, CONFIGURE_REQUEST, asked.2 + requests, asked.3.clone())]
            );
            requests += 1;
        }
        assert_eq!(requests, MAX_CONFIGURE);
        assert_eq!(line.provider.deadline(), None);
        assert_eq!(
            line.seen().last().map(String::as_str),
            Some("LCP given up: the machine answered no request")
        );
        // Nothing to run out once given up, and none without a session.
        assert_eq!(line.pass(RESTART), []);
        assert_eq!(Line::new(Proof::Pap).pass(RESTART), []);
    }

    /// Verifies: REQ-PPPOE-9, REQ-PPPOE-8. Technique: partition. Oracle: specification.
    /// PAP lets in the account with its password, once LCP agreed PAP, and
    /// nobody else. Its inputs: partition (before LCP is open; the right
    /// account and password; a wrong password; a wrong account; a request again
    /// after the Ack); decided by RFC 1334 section 2.2, RFC 1661 section 3.3;
    /// asked by RFC 1334 section 2.
    #[test]
    fn pap_lets_in_the_account_with_its_password_once_lcp_agreed_it_and_nobody_else() {
        let mut line = Line::new(Proof::Pap);
        line.dial();
        // Before LCP is open: discarded, unsaid.
        assert_eq!(
            line.send(
                PAP,
                pap::code::REQUEST,
                1,
                &pap_request(b"atomos", PASSWORD)
            ),
            []
        );
        let asked = line.begun();
        line.acknowledge(&asked);
        for data in [
            pap_request(b"atomos", b"not it"),
            pap_request(b"someone", PASSWORD),
            // A request that cannot be read: nobody's.
            b"\x09".to_vec(),
        ] {
            let refused = line.send(PAP, pap::code::REQUEST, 2, &data);
            assert_eq!(
                refused,
                [(
                    PAP,
                    pap::code::NAK,
                    2,
                    pap::write_message(pap::Field::fixed(b"wrong"))
                )]
            );
        }
        // Not a request, or not one at all: nothing.
        assert_eq!(line.send(PAP, pap::code::ACK, 2, b""), []);
        assert_eq!(line.ppp(&ppp::write(PAP, b"\x01")), []);
        let accepted = line.send(
            PAP,
            pap::code::REQUEST,
            3,
            &pap_request(b"atomos", PASSWORD),
        );
        assert_eq!(
            accepted[0],
            (
                PAP,
                pap::code::ACK,
                3,
                pap::write_message(pap::Field::fixed(b"welcome"))
            )
        );
        assert_eq!(
            (accepted[1].0, accepted[1].1, options(&accepted[1].3)),
            (
                IPCP,
                CONFIGURE_REQUEST,
                vec![(3, PROVIDER.octets().to_vec())]
            )
        );
        // Asked again, as a machine whose Ack was lost asks: acknowledged
        // again, and IPCP not begun twice.
        let again = line.send(
            PAP,
            pap::code::REQUEST,
            4,
            &pap_request(b"atomos", PASSWORD),
        );
        assert_eq!(
            again,
            [(
                PAP,
                pap::code::ACK,
                4,
                pap::write_message(pap::Field::fixed(b"welcome"))
            )]
        );
        let seen = line.seen();
        assert_eq!(
            seen[3..],
            [
                "PAP refused: account \"atomos\", a password of 6 bytes",
                "PAP refused: account \"someone\", a password of 18 bytes",
                "PAP refused: account \"\", a password of 0 bytes",
                "PAP accepted",
                "PAP accepted",
            ]
        );
        assert!(
            seen.iter().all(|line| !line.contains("the ISP's password")),
            "what it saw never says the password: {seen:?}"
        );
    }

    /// Verifies: REQ-PPPOE-13. Technique: state-transition. Oracle:
    /// specification. The provider plays the refusal a machine is to wait
    /// out (quirk Q-11) -- its account refused whatever the password until
    /// it is taken again -- and keeps each verdict with its time, which a
    /// test counts the machine's tries by: RFC 1334's Authenticate-Nak and
    /// -Ack.
    #[test]
    fn a_refused_account_is_refused_with_its_password_until_it_is_taken_again() {
        let mut line = Line::new(Proof::Pap);
        line.dial();
        let asked = line.begun();
        line.acknowledge(&asked);
        line.provider.refuse(true);
        let refused = line.send(
            PAP,
            pap::code::REQUEST,
            2,
            &pap_request(b"atomos", PASSWORD),
        );
        assert_eq!(
            refused,
            [(
                PAP,
                pap::code::NAK,
                2,
                pap::write_message(pap::Field::fixed(b"wrong"))
            )]
        );
        line.provider.refuse(false);
        let accepted = line.send(
            PAP,
            pap::code::REQUEST,
            3,
            &pap_request(b"atomos", PASSWORD),
        );
        assert_eq!(
            accepted[0],
            (
                PAP,
                pap::code::ACK,
                3,
                pap::write_message(pap::Field::fixed(b"welcome"))
            )
        );
        let verdicts: Vec<bool> = line
            .provider
            .verdicts()
            .iter()
            .map(|(_, taken)| *taken)
            .collect();
        assert_eq!(verdicts, [false, true]);
    }

    /// Verifies: REQ-PPPOE-9. Technique: partition. Oracle: specification.
    /// Where CHAP was agreed, the machine is challenged once LCP is open, and
    /// let in by the MD5 of the identifier, the password and the challenge
    /// under the account's name alone. Its inputs: partition (a wrong password,
    /// a wrong name, an old identifier, PAP instead, the right response);
    /// decided by RFC 1994 sections 4.1 and 4.2; asked by RFC 1994.
    #[test]
    fn where_chap_was_agreed_the_password_answers_a_challenge() {
        let mut line = Line::new(Proof::Chap);
        line.dial();
        let asked = line.begun();
        assert_eq!(options(&asked.3)[0], (3, vec![0xc2, 0x23, 0x05]));
        let challenged = line.acknowledge(&asked);
        assert_eq!(challenged.len(), 1);
        let (protocol, code, id, data) = challenged[0].clone();
        assert_eq!((protocol, code, data[0]), (CHAP, chap::code::CHALLENGE, 16));
        assert_eq!(&data[17..], NAME);
        let value = data[1..17].to_vec();
        let response = |password: &[u8], name: &[u8], id: u8| {
            let digest = md5::response(id, &atomos_secret::bytes(password), &value).expect("MD5");
            [&[16][..], &digest, name].concat()
        };
        // PAP is no answer where CHAP was agreed.
        let refused = line.send(
            PAP,
            pap::code::REQUEST,
            9,
            &pap_request(b"atomos", PASSWORD),
        );
        assert_eq!((refused[0].0, refused[0].1), (PAP, pap::code::NAK));
        for (password, name, identifier) in [
            (&b"not it"[..], &b"atomos"[..], id),
            (PASSWORD, b"someone", id),
            (PASSWORD, b"atomos", id.wrapping_add(1)),
        ] {
            let wrong = line.send(
                CHAP,
                chap::code::RESPONSE,
                identifier,
                &response(password, name, identifier),
            );
            assert_eq!(
                wrong,
                [(CHAP, chap::code::FAILURE, identifier, b"wrong".to_vec())]
            );
        }
        // A response that cannot be read, or what is no response: refused,
        // and nothing.
        let unread = line.send(CHAP, chap::code::RESPONSE, id, b"");
        assert_eq!((unread[0].0, unread[0].1), (CHAP, chap::code::FAILURE));
        assert_eq!(line.send(CHAP, chap::code::SUCCESS, id, b""), []);
        assert_eq!(line.ppp(&ppp::write(CHAP, b"\x02")), []);
        let right = line.send(
            CHAP,
            chap::code::RESPONSE,
            id,
            &response(PASSWORD, b"atomos", id),
        );
        assert_eq!(
            right[0],
            (CHAP, chap::code::SUCCESS, id, b"welcome".to_vec())
        );
        assert_eq!((right[1].0, right[1].1), (IPCP, CONFIGURE_REQUEST));
        let seen = line.seen();
        assert!(seen.contains(&"CHAP challenged".to_owned()), "{seen:?}");
        assert!(seen.contains(&"CHAP accepted".to_owned()), "{seen:?}");
        assert!(
            seen.contains(&"CHAP refused: account \"someone\"".to_owned()),
            "{seen:?}"
        );
        assert!(seen.iter().all(|line| !line.contains("the ISP's password")));
    }

    /// Verifies: REQ-PPPOE-5. Technique: decision-table. Oracle: specification.
    /// A Configure-Nak moves the provider to the method the machine suggests
    /// where it verifies that one; declining one it does not verify for another
    /// it does not, to CHAP, its own next; and otherwise it asks for its method
    /// again. Its inputs: decision table (the method asked, verified or not;
    /// the suggestion, verified, not, the same or none); decided by RFC 1661
    /// section 5.3, the simulator's own rule (crate documentation); asked by
    /// A-7, decision 0145.
    #[test]
    fn a_nak_moves_the_provider_to_a_method_it_verifies_or_has_it_ask_again() {
        let pap = value(Method::Pap);
        let chap = value(Method::ChapMd5);
        for (proof, suggested, next, said) in [
            (
                Proof::Pap,
                method(Method::ChapMd5),
                chap.clone(),
                &["LCP asked for CHAP instead"][..],
            ),
            (
                Proof::Chap,
                method(Method::Pap),
                pap.clone(),
                &["LCP asked for PAP instead"],
            ),
            (
                Proof::Pap,
                method(Method::MsChapV2),
                pap.clone(),
                &["LCP asked for PAP again"],
            ),
            (
                Proof::MsChapV1,
                method(Method::Pap),
                pap.clone(),
                &["LCP declined MS-CHAPv1", "LCP asked for PAP instead"],
            ),
            (
                Proof::MsChapV1,
                method(Method::MsChapV2),
                chap.clone(),
                &["LCP declined MS-CHAPv1"],
            ),
            (
                Proof::EapMd5,
                method(Method::ChapMd5),
                chap.clone(),
                &["LCP declined EAP-MD5", "LCP asked for CHAP instead"],
            ),
            (
                Proof::EapMd5,
                codec::write(3, &[0xc2]),
                chap.clone(),
                &["LCP declined EAP-MD5"],
            ),
            (
                Proof::Chap,
                codec::write(5, &[9, 9, 9, 9]),
                chap.clone(),
                &["LCP Configure-Nak without the method"],
            ),
        ] {
            let mut line = Line::new(proof);
            line.dial();
            let asked = line.begun();
            let again = line.send(LCP, CONFIGURE_NAK, asked.2, &suggested);
            assert_eq!(again.len(), 1, "{proof}: {again:?}");
            assert_eq!(options(&again[0].3)[0], (3, next), "{proof}");
            assert_eq!(line.seen()[2..], *said, "{proof}");
            // A Nak of an earlier request is none.
            assert_eq!(line.send(LCP, CONFIGURE_NAK, asked.2, &suggested), []);
            assert_eq!(line.seen().len(), 2 + said.len(), "{proof}");
        }
    }

    /// REQ: A-7, Q-547's answer -- a test needs a concentrator that takes PAP
    /// and nothing else. Technique: state transition (asked, Naked toward
    /// CHAP, asked again; Rejected; agreed). Oracle: RFC 1661 section 5.3,
    /// RFC 1334.
    #[test]
    fn a_concentrator_that_insists_on_pap_asks_for_it_again_and_takes_nothing_else() {
        let pap = value(Method::Pap);
        let mut line = Line::new(Proof::PapAlone(Refusal::Terminated));
        line.dial();
        let asked = line.begun();
        assert_eq!(options(&asked.3)[0], (3, pap.clone()));
        // Naked toward CHAP, as a machine that refuses PAP Naks it: PAP
        // asked for again, never CHAP, however often the machine Naks it.
        let again = line.send(LCP, CONFIGURE_NAK, asked.2, &method(Method::ChapMd5));
        assert_eq!(again.len(), 1, "{again:?}");
        assert_eq!((again[0].0, again[0].1), (LCP, CONFIGURE_REQUEST));
        assert_eq!(options(&again[0].3)[0], (3, pap.clone()));
        let twice = line.send(LCP, CONFIGURE_NAK, again[0].2, &method(Method::ChapMd5));
        assert_eq!(options(&twice[0].3)[0], (3, pap.clone()));
        assert_eq!(
            line.seen()[2..],
            ["LCP asked for PAP again", "LCP asked for PAP again"]
        );
        // Agreed to, by a machine that admits PAP: the account and its
        // password let in.
        assert_eq!(line.acknowledge(&twice[0]), []);
        let accepted = line.send(
            PAP,
            pap::code::REQUEST,
            3,
            &pap_request(b"atomos", PASSWORD),
        );
        assert_eq!((accepted[0].0, accepted[0].1), (PAP, pap::code::ACK));
        for refusal in [Refusal::Terminated, Refusal::Unanswered] {
            let proof = Proof::PapAlone(refusal);
            assert_eq!(proof.to_string(), "PAP alone");
            assert_eq!(proof.method(), Method::Pap);
            assert_eq!(proof.verified(), [Method::Pap]);
            assert_eq!(proof.refusal(), refusal);
        }
        assert_eq!(Proof::Pap.verified(), crate::VERIFIED);
        assert_eq!(Proof::Pap.refusal(), Refusal::Terminated);
    }

    /// REQ: A-7, Q-547's answer -- a concentrator that insists on PAP and
    /// meets the machine's Reject of it with nothing, as some providers do.
    /// Technique: state transition (asked, Rejected, the Restart timer run
    /// out). Oracle: RFC 1661 sections 4.6 and 5.4.
    #[test]
    fn a_concentrator_that_leaves_a_reject_of_pap_unanswered_asks_again_until_it_gives_up() {
        let mut line = Line::new(Proof::PapAlone(Refusal::Unanswered));
        line.dial();
        let mut asked = line.begun();
        let mut sent = 1;
        loop {
            let rejected = options(&asked.3)[0].clone();
            assert_eq!(rejected, (3, value(Method::Pap)), "{asked:?}");
            let answered = line.send(
                LCP,
                CONFIGURE_REJECT,
                asked.2,
                &codec::write(rejected.0, &rejected.1),
            );
            assert_eq!(answered, []);
            let again = line.pass(RESTART);
            let Some(next) = again.into_iter().next() else {
                break;
            };
            assert_eq!((next.0, next.1), (LCP, CONFIGURE_REQUEST));
            asked = next;
            sent += 1;
        }
        assert_eq!(sent, usize::from(MAX_CONFIGURE));
        let seen = line.seen();
        assert_eq!(
            seen.iter()
                .filter(|saw| *saw == "LCP: the Reject of PAP unanswered")
                .count(),
            sent
        );
        assert_eq!(
            seen.last().map(String::as_str),
            Some("LCP given up: the machine answered no request")
        );
        assert!(
            !seen.iter().any(|saw| saw.starts_with("LCP refused")),
            "{seen:?}"
        );
        assert_eq!(line.provider.carrying(), None);
        assert_eq!(line.provider.deadline(), None);
    }

    /// REQ: A-7 -- a provider hung up asking for PAP alone holds the next
    /// session to it: CHAP suggested is not taken. Technique: state
    /// transition (hung up, dialled again). Oracle: RFC 1661 section 5.3.
    #[test]
    fn a_provider_hung_up_asking_for_pap_alone_insists_on_it_in_the_next_session() {
        let mut line = Line::new(Proof::Pap);
        line.dial();
        assert_eq!(
            line.provider
                .hang_up(Some(Proof::PapAlone(Refusal::Unanswered)))
                .len(),
            1
        );
        line.dial();
        let asked = line.begun();
        let again = line.send(LCP, CONFIGURE_NAK, asked.2, &method(Method::ChapMd5));
        assert_eq!(options(&again[0].3)[0], (3, value(Method::Pap)));
        let rejected = line.send(
            LCP,
            CONFIGURE_REJECT,
            again[0].2,
            &codec::write(3, &value(Method::Pap)),
        );
        assert_eq!(rejected, []);
        let seen = line.seen();
        assert_eq!(
            seen[seen.len() - 2..],
            [
                "LCP asked for PAP again",
                "LCP: the Reject of PAP unanswered"
            ]
        );
    }

    /// Verifies: REQ-PPPOE-9. Technique: state-transition. Oracle: specification.
    /// A machine that agrees to a method a machine of atomos's must decline is
    /// said to have, and nothing follows: no challenge, no session. Its inputs:
    /// state transition; decided by M4.29, the crate documentation; asked by
    /// the cryptography standard of 2026-12-13.
    #[test]
    fn a_machine_that_agrees_to_a_method_it_must_decline_is_said_to_and_gets_nothing() {
        for (proof, value) in [
            (Proof::MsChapV1, value(Method::MsChapV1)),
            (Proof::EapMd5, value(Method::Eap)),
        ] {
            let mut line = Line::new(proof);
            line.dial();
            let asked = line.begun();
            assert_eq!(options(&asked.3)[0], (3, value), "{proof}");
            assert_eq!(line.acknowledge(&asked), [], "{proof}");
            assert_eq!(
                line.seen()[2..],
                [
                    "LCP acknowledged".to_owned(),
                    format!("LCP: the machine agreed to {proof}")
                ]
            );
            assert_eq!(
                line.send(
                    PAP,
                    pap::code::REQUEST,
                    1,
                    &pap_request(b"atomos", PASSWORD)
                )[0]
                .1,
                pap::code::NAK
            );
            assert_eq!(line.provider.carrying(), None);
        }
    }

    /// Verifies: REQ-PPPOE-5. Technique: state-transition. Oracle: specification.
    /// A Reject of the method is not asked again, and once LCP is open without
    /// one, the provider says so and ends LCP. Its inputs: state transition;
    /// decided by RFC 1661 sections 5.4 and 5.5; asked by RFC 1661 section 5.4
    /// and pppd's rule for a peer that refuses to authenticate.
    #[test]
    fn a_machine_that_refuses_to_prove_who_it_is_is_let_go() {
        // Whether the provider verifies the method rejected or not: the
        // machine agreed to none, and is said to have refused it.
        for proof in [
            Proof::Pap,
            Proof::MsChapV1,
            Proof::PapAlone(Refusal::Terminated),
        ] {
            let mut line = Line::new(proof);
            line.dial();
            let asked = line.begun();
            let rejected = options(&asked.3)[0].clone();
            let again = line.send(
                LCP,
                CONFIGURE_REJECT,
                asked.2,
                &codec::write(rejected.0, &rejected.1),
            );
            assert_eq!(options(&again[0].3), [(5, MAGIC.to_vec())], "{proof}");
            let ended = line.acknowledge(&again[0]);
            assert_eq!(
                ended
                    .iter()
                    .map(|sent| (sent.0, sent.1))
                    .collect::<Vec<_>>(),
                [(LCP, TERMINATE_REQUEST)],
                "{proof}"
            );
            assert_eq!(
                line.seen()[2..],
                [
                    "LCP acknowledged".to_owned(),
                    format!("LCP refused {}", Named(proof.method()))
                ]
            );
            // Its Terminate-Request unanswered: sent again on the timer.
            assert_eq!(line.provider.deadline(), Some(line.now + RESTART));
            let again = line.pass(RESTART);
            assert_eq!(
                again
                    .iter()
                    .map(|sent| (sent.0, sent.1))
                    .collect::<Vec<_>>(),
                [(LCP, TERMINATE_REQUEST)],
                "{proof}"
            );
        }
    }

    /// Verifies: REQ-PPPOE-10. Technique: boundary. Oracle: specification.
    /// A machine that never agrees, or rejects what LCP cannot do without, has
    /// the negotiation given up, said with why. Its inputs: boundary (the most
    /// exchanges a negotiation takes); decided by RFC 1661 sections 4.6 and
    /// 5.6, `MOST_EXCHANGES`; asked by RFC 1661 section 4.6.
    #[test]
    fn a_negotiation_that_never_converges_or_is_rejected_is_given_up_and_said_why() {
        let mut line = Line::new(Proof::Pap);
        line.dial();
        let mut asked = line.begun();
        let mut exchanges = 1;
        loop {
            let again = line.send(LCP, CONFIGURE_NAK, asked.2, &method(Method::MsChapV2));
            let Some(next) = again.into_iter().next() else {
                break;
            };
            asked = next;
            exchanges += 1;
        }
        assert_eq!(exchanges, MOST_EXCHANGES);
        // Asked again on every Nak but the last, which nothing follows.
        let seen = line.seen();
        let again = seen
            .iter()
            .filter(|line| *line == "LCP asked for PAP again")
            .count();
        assert_eq!(again, usize::from(MOST_EXCHANGES) - 1);
        assert_eq!(
            seen.last().map(String::as_str),
            Some("LCP given up: the machine and the provider never agreed")
        );
        let mut line = Line::new(Proof::Pap);
        line.dial();
        line.begun();
        assert_eq!(
            line.send(LCP, CODE_REJECT, 7, &[CONFIGURE_REQUEST.byte(), 1, 0, 4]),
            []
        );
        assert_eq!(
            line.seen().last().map(String::as_str),
            Some("LCP given up: the machine rejected the protocol")
        );
    }

    /// Verifies: REQ-PPPOE-6, REQ-PPPOE-8. Technique: state-transition. Oracle: specification.
    /// IPCP hands the machine its address and the world beyond as its name
    /// servers, refuses every other option, and is up -- the session carrying
    /// IP -- once both requests are acknowledged. Its inputs: state transition
    /// and partition (an unspecified address and servers, a compression asked
    /// for, the right values; the machine's Ack before and after); decided by
    /// RFC 1332 sections 3.2 and 3.3, RFC 1877, RFC 1661 section 4; asked by
    /// RFC 1332, Q-157.
    #[test]
    fn ipcp_hands_out_the_address_and_the_name_servers_and_is_up_once_both_agree() {
        let mut line = Line::new(Proof::Pap);
        line.dial();
        // Before the machine proved who it is: nothing of IPCP.
        let asked = line.begun();
        line.acknowledge(&asked);
        assert_eq!(
            line.send(IPCP, CONFIGURE_REQUEST, 1, &asked_for(MACHINE)),
            []
        );
        let accepted = line.send(
            PAP,
            pap::code::REQUEST,
            3,
            &pap_request(b"atomos", PASSWORD),
        );
        let told = accepted[1].clone();
        let unspecified = [
            codec::write(3, &[0; 4]),
            codec::write(129, &[0; 4]),
            codec::write(131, &[0; 4]),
        ]
        .concat();
        let corrected = line.send(IPCP, CONFIGURE_REQUEST, 4, &unspecified);
        assert_eq!((corrected[0].1, corrected[0].2), (CONFIGURE_NAK, 4));
        assert_eq!(corrected[0].3, asked_for(MACHINE));
        let compressed = [
            codec::write(3, &MACHINE.octets()),
            codec::write(2, &[0x00, 0x2d, 0x0f, 0x01]),
        ]
        .concat();
        let rejected = line.send(IPCP, CONFIGURE_REQUEST, 5, &compressed);
        assert_eq!(
            rejected,
            [(
                IPCP,
                CONFIGURE_REJECT,
                5,
                codec::write(2, &[0x00, 0x2d, 0x0f, 0x01])
            )]
        );
        // The machine's request acknowledged before its Ack of ours: not up
        // yet.
        let taken = line.send(IPCP, CONFIGURE_REQUEST, 6, &asked_for(MACHINE));
        assert_eq!(taken, [(IPCP, CONFIGURE_ACK, 6, asked_for(MACHINE))]);
        assert_eq!(line.provider.carrying(), None);
        assert_eq!(line.acknowledge(&told), []);
        assert_eq!(line.provider.carrying(), Some(MACHINE));
        assert_eq!(line.provider.deadline(), None);
        assert_eq!(
            line.seen()[4..],
            ["IPCP acknowledged", "IPCP up, the machine at 203.0.113.2"]
        );
        // A control packet of IPCP that cannot be read: nothing.
        assert_eq!(line.ppp(&ppp::write(IPCP, b"\x01")), []);
    }

    /// Verifies: REQ-PPPOE-10. Technique: state-transition. Oracle: specification.
    /// IPCP ended by the machine is acknowledged and finished once its timer
    /// runs out, the session no longer carrying IP and nothing said to be given
    /// up. Its inputs: state transition (Opened, Stopping, Stopped); decided by
    /// RFC 1661's table, RTR in Opened and TO- in Stopping; asked by RFC 1661
    /// sections 4.1 and 5.5.
    #[test]
    fn ipcp_ended_by_the_machine_finishes_without_being_given_up() {
        let mut line = Line::new(Proof::Pap);
        line.up();
        let ended = line.send(IPCP, TERMINATE_REQUEST, 8, b"");
        assert_eq!(ended, [(IPCP, TERMINATE_ACK, 8, Vec::new())]);
        assert_eq!(line.provider.carrying(), None);
        let said = line.seen().len();
        assert_eq!(line.pass(RESTART), []);
        assert_eq!(line.provider.deadline(), None);
        assert_eq!(line.seen().len(), said, "{:?}", line.seen());
    }

    /// Verifies: REQ-PPPOE-6, REQ-PPPOE-10. Technique: state-transition. Oracle: specification.
    /// The provider's own address is its own: a Nak of it changes nothing, a
    /// Reject has it asked for no more, and a request unanswered is given up
    /// after Max-Configure. Its inputs: state transition; decided by RFC 1661
    /// sections 4.6, 5.3 and 5.4; asked by RFC 1332 section 3.3, RFC 1661
    /// sections 4.6 and 5.4.
    #[test]
    fn the_provider_s_own_address_is_naked_in_vain_rejected_for_good_and_given_up_unanswered() {
        let mut line = Line::new(Proof::Pap);
        line.dial();
        let asked = line.begun();
        line.acknowledge(&asked);
        let accepted = line.send(
            PAP,
            pap::code::REQUEST,
            3,
            &pap_request(b"atomos", PASSWORD),
        );
        let told = accepted[1].clone();
        let other = codec::write(3, &[10, 0, 0, 1]);
        let again = line.send(IPCP, CONFIGURE_NAK, told.2, &other);
        assert_eq!(again[0].3, told.3);
        let refused = line.send(IPCP, CONFIGURE_REJECT, again[0].2, &told.3);
        assert_eq!(
            (refused[0].1, refused[0].3.clone()),
            (CONFIGURE_REQUEST, Vec::new())
        );
        let mut requests = 1;
        while !line.pass(RESTART).is_empty() {
            requests += 1;
        }
        assert_eq!(requests, MAX_CONFIGURE);
        assert_eq!(
            line.seen().last().map(String::as_str),
            Some("IPCP given up: the machine answered no request")
        );
    }

    /// Verifies: REQ-PPPOE-10. Technique: state-transition. Oracle: specification.
    /// Once up, the session carries IP both ways, from the machine's card
    /// alone, and not before nor after it ended. Its inputs: state transition;
    /// decided by RFC 2516 section 7, RFC 1661 section 3; asked by Q-157.
    #[test]
    fn once_up_the_session_carries_ip_both_ways_and_not_before() {
        let packet = b"\x45an IPv4 packet";
        let mut line = Line::new(Proof::Pap);
        line.dial();
        assert_eq!(line.ppp(&ppp::write(IPV4, packet)), []);
        assert_eq!(line.provider.carried(packet), None);
        line.up();
        assert_eq!(
            line.ppp(&ppp::write(IPV4, packet)),
            [Out::Beyond(packet.to_vec())]
        );
        // Beyond, and nothing back to the machine.
        let session = line.session;
        assert_eq!(controls(session, line.ppp(&ppp::write(IPV4, packet))), []);
        // From another card in the session: not carried.
        let stranger = ethernet::write(
            OURS,
            [0x52, 0x54, 0, 0, 9, 9],
            ethernet::PPPOE_SESSION,
            &session::write(line.session, &ppp::write(IPV4, packet)),
        );
        assert_eq!(line.frame(&stranger), []);
        let back = line.provider.carried(packet).expect("into the session");
        let read = ethernet::read(&back).expect("a frame");
        assert_eq!(
            (read.destination, read.ethertype),
            (CARD, ethernet::PPPOE_SESSION)
        );
        let carried = session::read(read.payload).expect("a session packet");
        assert_eq!(carried.session, line.session);
        assert_eq!(
            ppp::read(carried.ppp).expect("PPP"),
            ppp::Packet {
                protocol: IPV4,
                information: packet
            }
        );
        // Ended by the machine: nothing more, either way.
        let session = line.session.get();
        line.discovery(Code::Termination, session, &[]);
        assert_eq!(line.ppp(&ppp::write(IPV4, packet)), []);
        assert_eq!(line.provider.carried(packet), None);
        assert_eq!(line.seen().last().map(String::as_str), Some("PADT"));
    }

    /// Verifies: REQ-PPPOE-10. Technique: state-transition. Oracle: specification.
    /// The provider hangs up: LCP told, the session ended; the next session is
    /// a new one, with the next address, asked first for what the last one
    /// settled on or what the hang-up asked for. Its inputs: state transition;
    /// decided by RFC 1661 section 5.5, RFC 2516 section 5.5, the crate
    /// documentation; asked by Q-157's ugly cases.
    #[test]
    fn hung_up_the_session_ends_and_the_next_is_a_new_one_asked_for_what_was_settled() {
        // Nothing to hang up before a session was asked for; before the
        // machine spoke LCP, the session alone is ended.
        assert_eq!(
            Line::new(Proof::Pap).provider.hang_up(None),
            Vec::<Vec<u8>>::new()
        );
        let mut line = Line::new(Proof::Pap);
        line.dial();
        assert_eq!(line.provider.hang_up(None).len(), 1);
        let mut line = Line::new(Proof::Pap);
        line.up();
        let ended = line.provider.hang_up(None);
        assert_eq!(ended.len(), 2);
        let told = controls(SESSION, vec![Out::Machine(ended[0].clone())]);
        assert_eq!((told[0].0, told[0].1), (LCP, TERMINATE_REQUEST));
        let read = ethernet::read(&ended[1]).expect("a frame");
        let padt = discovery::read(read.payload).expect("a PADT");
        assert_eq!(
            (padt.code, padt.session),
            (Code::Termination, SESSION.get())
        );
        assert_eq!(line.provider.carrying(), None);
        // The ended session's frames are answered no more.
        assert_eq!(line.send(LCP, ECHO_REQUEST, 1, &[1, 2, 3, 4]), []);
        // Dialled again: the next session, its address the next, asked for
        // PAP again -- what the first settled on.
        assert_eq!(line.dial().get(), SESSION.get() + 1);
        let asked = line.begun();
        assert_eq!(options(&asked.3)[0], (3, value(Method::Pap)));
        line.acknowledge(&asked);
        line.send(
            PAP,
            pap::code::REQUEST,
            3,
            &pap_request(b"atomos", PASSWORD),
        );
        line.send(IPCP, CONFIGURE_REQUEST, 6, &asked_for(MACHINE));
        let corrected = line.send(IPCP, CONFIGURE_REQUEST, 7, &asked_for(MACHINE));
        assert_eq!(options(&corrected[0].3), [(3, vec![203, 0, 113, 3])]);
        // Moved to CHAP, and hung up: the next asks CHAP first; hung up
        // asking MS-CHAPv1, the one after asks that.
        let mut line = Line::new(Proof::Pap);
        line.dial();
        let asked = line.begun();
        line.send(LCP, CONFIGURE_NAK, asked.2, &method(Method::ChapMd5));
        line.provider.hang_up(None);
        line.dial();
        assert_eq!(options(&line.begun().3)[0], (3, value(Method::ChapMd5)));
        line.provider.hang_up(Some(Proof::MsChapV1));
        line.dial();
        assert_eq!(options(&line.begun().3)[0], (3, value(Method::MsChapV1)));
        assert!(line.seen().contains(&"hung up session 2".to_owned()));
    }

    /// Verifies: REQ-PPPOE-8. Technique: partition. Oracle: specification.
    /// Once open, Echo-Requests are answered with the provider's magic number,
    /// other echoes and discards answered by nothing; a Terminate-Request ends
    /// LCP and the networks with it, and a request negotiates again; an unknown
    /// code is Code-Rejected. Its inputs: partition (each code, in Opened and
    /// before); decided by RFC 1661 sections 5.5 to 5.9; asked by RFC 1661
    /// sections 5.5, 5.8 and 5.6.
    #[test]
    fn once_open_lcp_answers_echoes_ends_on_a_terminate_and_negotiates_again_on_a_request() {
        let mut line = Line::new(Proof::Pap);
        line.up();
        let echoed = line.send(LCP, ECHO_REQUEST, 11, b"mmmmdata");
        assert_eq!(
            echoed,
            [(LCP, ECHO_REPLY, 11, [&MAGIC[..], b"data"].concat())]
        );
        for code in [ECHO_REPLY, DISCARD_REQUEST, IDENTIFICATION, PROTOCOL_REJECT] {
            assert_eq!(line.send(LCP, code, 12, b"mmmm"), [], "{code:?}");
        }
        assert_eq!(line.ppp(&ppp::write(LCP, b"\x09")), []);
        let unknown = line.send(LCP, ControlCode::new(99), 13, b"");
        assert_eq!(
            (unknown[0].1, unknown[0].3.clone()),
            (CODE_REJECT, control::write(ControlCode::new(99), 13, b""))
        );
        // A request: negotiated again, and the networks down until the
        // machine proved who it is again.
        let again = line.send(LCP, CONFIGURE_REQUEST, 14, &machine_s());
        assert_eq!(
            again.iter().map(|sent| sent.1).collect::<Vec<_>>(),
            [CONFIGURE_REQUEST, CONFIGURE_ACK]
        );
        assert_eq!(line.provider.carrying(), None);
        line.acknowledge(&again[0]);
        // Not proved again yet: a protocol the session does not speak is
        // discarded, and Protocol-Rejected once the machine proved it.
        assert_eq!(line.send(IPV6CP, CONFIGURE_REQUEST, 1, b""), []);
        let accepted = line.send(
            PAP,
            pap::code::REQUEST,
            3,
            &pap_request(b"atomos", PASSWORD),
        );
        assert_eq!((accepted[0].0, accepted[0].1), (PAP, pap::code::ACK));
        let rejected = line.send(IPV6CP, CONFIGURE_REQUEST, 1, b"");
        assert_eq!((rejected[0].0, rejected[0].1), (LCP, PROTOCOL_REJECT));
        // Ended by the machine: acknowledged, said, and the networks down.
        let ended = line.send(LCP, TERMINATE_REQUEST, 15, b"");
        assert_eq!(ended, [(LCP, TERMINATE_ACK, 15, Vec::new())]);
        assert_eq!(
            line.seen().last().map(String::as_str),
            Some("LCP terminated")
        );
        assert_eq!(line.send(LCP, TERMINATE_ACK, 16, b""), []);
    }

    /// Verifies: REQ-PPPOE-8. Technique: partition. Oracle: specification.
    /// A protocol of the provider's that the machine Protocol-Rejects ends:
    /// IPCP alone, where IPCP is rejected; LCP and the session's IP, where
    /// LCP or the method is; nothing, for a protocol the provider never
    /// sent. Its inputs: one protocol of each class; decided by RFC 1661
    /// sections 5.7 and 4.1 (RXJ-).
    #[test]
    fn a_protocol_the_machine_rejects_ends_its_layer_and_says_so() {
        let mut line = Line::new(Proof::Pap);
        line.up();
        let ended = line.send(LCP, PROTOCOL_REJECT, 20, &[0x80, 0x21, 1, 1, 0, 4]);
        assert_eq!(
            ended
                .iter()
                .map(|sent| (sent.0, sent.1))
                .collect::<Vec<_>>(),
            [(IPCP, TERMINATE_REQUEST)]
        );
        assert_eq!(line.provider.carrying(), None);
        assert_eq!(line.send(IPCP, TERMINATE_ACK, ended[0].2, b""), []);
        assert_eq!(
            line.seen().last().map(String::as_str),
            Some("IPCP given up: the machine rejected the protocol")
        );
        for method in [PAP, LCP] {
            let mut line = Line::new(Proof::Pap);
            line.up();
            let rejected = [&method.number().to_be_bytes()[..], &[1, 1, 0, 4]].concat();
            let ended = line.send(LCP, PROTOCOL_REJECT, 20, &rejected);
            assert_eq!(
                ended
                    .iter()
                    .map(|sent| (sent.0, sent.1))
                    .collect::<Vec<_>>(),
                [(LCP, TERMINATE_REQUEST)],
                "{method:?}"
            );
            assert_eq!(line.provider.carrying(), None);
            assert_eq!(line.send(LCP, TERMINATE_ACK, ended[0].2, b""), []);
            assert_eq!(
                line.seen().last().map(String::as_str),
                Some("LCP given up: the machine rejected the protocol"),
                "{method:?}"
            );
        }
    }

    /// Verifies: REQ-PPPOE-8. Technique: boundary. Oracle: specification.
    /// A protocol the session does not speak is Protocol-Rejected once the
    /// machine proved who it is, quoting no more than the machine receives, and
    /// discarded before. Its inputs: boundary (a packet longer than the
    /// machine's MRU); decided by RFC 1661 sections 3.3, 3.4 and 5.7; asked by
    /// RFC 1661 section 5.7.
    #[test]
    fn other_protocols_are_rejected_once_the_machine_proved_who_it_is_and_discarded_before() {
        let offered = control::write(CONFIGURE_REQUEST, 1, &[1, 10, 1, 2, 3, 4, 5, 6, 7, 8]);
        let mut line = Line::new(Proof::Pap);
        line.dial();
        // Before LCP is open, and once it is but before the machine proved
        // who it is: discarded.
        assert_eq!(line.ppp(&ppp::write(IPV6CP, &offered)), []);
        let asked = line.begun();
        line.acknowledge(&asked);
        assert_eq!(line.ppp(&ppp::write(IPV6CP, &offered)), []);
        line.send(
            PAP,
            pap::code::REQUEST,
            3,
            &pap_request(b"atomos", PASSWORD),
        );
        let rejected = line.send(
            IPV6CP,
            CONFIGURE_REQUEST,
            1,
            &[1, 10, 1, 2, 3, 4, 5, 6, 7, 8],
        );
        assert_eq!(
            rejected[0],
            (
                LCP,
                PROTOCOL_REJECT,
                asked.2 + 1,
                [&IPV6CP.number().to_be_bytes()[..], &offered].concat()
            )
        );
        let long = vec![0; 2000];
        let rejected = controls(
            SESSION,
            line.ppp(&ppp::write(atomos_pppoe::ppp::protocol::IPV6, &long)),
        );
        assert_eq!(rejected[0].3.len(), 1492 - 4);
        // A machine that receives less: quoted no more than that.
        let mut line = Line::new(Proof::Pap);
        line.dial();
        let least = [codec::write(1, &576_u16.to_be_bytes()), machine_s()].concat();
        let sent = line.send(LCP, CONFIGURE_REQUEST, 1, &least);
        assert_eq!(sent[1], (LCP, CONFIGURE_ACK, 1, least));
        line.acknowledge(&sent[0]);
        line.send(
            PAP,
            pap::code::REQUEST,
            3,
            &pap_request(b"atomos", PASSWORD),
        );
        let rejected = controls(
            SESSION,
            line.ppp(&ppp::write(atomos_pppoe::ppp::protocol::IPV6, &long)),
        );
        assert_eq!(rejected[0].3.len(), 576 - 4);
    }

    /// Verifies: REQ-PPPOE-10. Technique: partition. Oracle: specification.
    /// A dead line answers nothing, and what reached it is seen once in a row.
    /// Its inputs: partition (each kind of frame); decided by the crate
    /// documentation; asked by Q-157.
    #[test]
    fn a_dead_line_answers_nothing_and_what_reached_it_is_seen_once_in_a_row() {
        let mut line = Line::new(Proof::Pap);
        line.up();
        let frame =
            |ethertype: u16, payload: &[u8]| ethernet::write(OURS, CARD, ethertype, payload);
        let lcp = |code: ControlCode| {
            frame(
                ethernet::PPPOE_SESSION,
                &session::write(SESSION, &ppp::write(LCP, &control::write(code, 1, b"mmmm"))),
            )
        };
        let discovered = |code: Code, session: u16| {
            frame(
                ethernet::PPPOE_DISCOVERY,
                &discovery::write(code, session, &[]),
            )
        };
        for heard in [
            lcp(ECHO_REQUEST),
            lcp(ECHO_REQUEST),
            discovered(Code::Termination, SESSION.get()),
            discovered(Code::Initiation, 0),
            discovered(Code::Request, 0),
            discovered(Code::Offer, 0),
            lcp(TERMINATE_REQUEST),
            frame(
                ethernet::PPPOE_SESSION,
                &session::write(
                    SESSION,
                    &ppp::write(IPCP, &control::write(CONFIGURE_REQUEST, 1, b"")),
                ),
            ),
            vec![0; 10],
            frame(0x0800, b""),
            frame(ethernet::PPPOE_DISCOVERY, b"\x11"),
        ] {
            line.provider.unheard(&heard, line.now);
        }
        assert_eq!(
            line.provider.looked(),
            [line.now],
            "its look kept, with its time"
        );
        let seen = line.seen();
        assert_eq!(
            seen[seen.len() - 5..],
            [
                "unanswered: LCP echo",
                "unanswered: PADT",
                "unanswered: PADI",
                "unanswered: PADR",
                "unanswered: LCP terminate"
            ]
        );
    }

    /// Verifies: REQ-PPPOE-8. Technique: partition. Oracle: specification.
    /// What the provider cannot read, or what is not for its session, it
    /// answers nothing. Its inputs: partition (each layer malformed; another
    /// session; a discovery code the machine does not send); decided by RFC
    /// 2516 sections 4 and 5; asked by RFC 2516, RFC 1661 section 5.
    #[test]
    fn what_the_provider_cannot_read_or_is_not_its_session_s_it_answers_nothing() {
        let mut line = Line::new(Proof::Pap);
        line.up();
        let frame =
            |ethertype: u16, payload: &[u8]| ethernet::write(OURS, CARD, ethertype, payload);
        for unread in [
            vec![0; 10],
            frame(0x0800, b""),
            frame(ethernet::PPPOE_DISCOVERY, b"\x11"),
            frame(
                ethernet::PPPOE_DISCOVERY,
                &discovery::write(Code::Offer, 0, &[]),
            ),
            frame(
                ethernet::PPPOE_DISCOVERY,
                &discovery::write(Code::Termination, 9, &[]),
            ),
            frame(ethernet::PPPOE_SESSION, b"\x11"),
            frame(
                ethernet::PPPOE_SESSION,
                &session::write(
                    session::Id::fixed::<9>(),
                    &ppp::write(LCP, &control::write(ECHO_REQUEST, 1, b"")),
                ),
            ),
            frame(ethernet::PPPOE_SESSION, &session::write(SESSION, b"\x00")),
        ] {
            assert_eq!(line.frame(&unread), [], "{unread:02x?}");
        }
        assert_eq!(line.provider.carrying(), Some(MACHINE), "still up");
    }

    /// Verifies: REQ-PPPOE-7. Technique: partition. Oracle: specification.
    /// What the provider saw names each method by the word of its proof, as
    /// the hand-written simulator's lines did, and any other as PPP names
    /// it. Its inputs: the provider's four proofs, and a method beyond them.
    #[test]
    fn a_method_beyond_the_provider_s_words_is_said_as_ppp_names_it() {
        for (method, word) in [
            (Method::Pap, "PAP"),
            (Method::ChapMd5, "CHAP"),
            (Method::MsChapV1, "MS-CHAPv1"),
            (Method::Eap, "EAP-MD5"),
            (Method::MsChapV2, "MS-CHAPv2"),
        ] {
            assert_eq!(Named(method).to_string(), word);
        }
    }

    #[test]
    fn a_session_refused_before_ipcp_is_handed_no_address_and_moves_none() {
        // A machine that dials before it knows its password -- its secret
        // not yet given to the dialler -- is refused session after session;
        // the first that proves who it is and comes up is handed the first
        // address, as the world beyond expects it there.
        let mut line = Line::new(Proof::Pap);
        for _ in 0..3 {
            let session = line.dial();
            let asked = line.begun();
            assert_eq!(line.acknowledge(&asked), []);
            let refused = line.send(PAP, pap::code::REQUEST, 3, &pap_request(b"atomos", b""));
            assert_eq!(
                (refused[0].0, refused[0].1),
                (PAP, pap::code::NAK),
                "refused"
            );
            let _ = line.discovery(Code::Termination, session.get(), &[]);
        }
        let _ = line.up();
        assert_eq!(line.provider.carrying(), Some(MACHINE));
        let seen = line.seen();
        assert!(seen.contains(&"PADR: session 4".to_owned()), "{seen:?}");
        assert!(
            seen.contains(&"IPCP up, the machine at 203.0.113.2".to_owned()),
            "{seen:?}"
        );
    }
}
