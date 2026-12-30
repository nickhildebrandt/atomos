// SPDX-License-Identifier: Apache-2.0

//! The PPP link of one session, through RFC 1661's phases (section 3.2):
//! LCP establishes it; the concentrator's method proves who we are; IPCP
//! opens IPv4; and it ends where LCP finishes -- or the moment the session
//! under it does.
//!
//! Once LCP is open the link is watched: an Echo-Request whenever nothing
//! was received for an interval, and the line taken to be dead after a
//! number of them in a row went unanswered (RFC 1661 section 5.8; pppd's
//! `lcp-echo-adaptive`). A concentrator that answers none while traffic
//! flows is let be (quirk Q-9). Where RFC 4638 agreed a payload of 1500,
//! the link says an MTU of no more than 1492 until an Echo-Request of the
//! full size came back (RFC 4638 section 5.2). Our own magic number coming
//! back -- in a request, a Nak, an echo -- is a sign of a looped-back link,
//! and [`lcp::LOOPBACK_LIMIT`](crate::lcp::LOOPBACK_LIMIT) of them end it.
//!
//! A protocol the link does not speak is Protocol-Rejected once LCP is
//! open, EAP's among them, unread (M4.29); CCP's too, as nothing here
//! compresses; and IPv6CP's, as IPv4 alone is carried -- noted, for a line
//! that refuses IPv4 and offers IPv6 is a DS-Lite line. So is a frame
//! whose protocol field no protocol can have, which RFC 1661 section 2
//! says is to be treated as one of an unrecognised protocol. A packet of a
//! method that was not agreed, or of IPCP before the network phase, is
//! passed by: a concentrator cannot talk the link out of the method it
//! agreed to, nor past it.
//!
//! IPv4 refused -- IPCP Protocol-Rejected, or its IP-Address
//! Configure-Rejected -- ends the link, as [`Failure::Ipv6Only`] where the
//! concentrator offered IPv6CP in the session, as [`Failure::Rejected`]
//! where it did not. IPCP given up otherwise -- unanswered, never agreeing
//! -- is that failure, whatever was offered: a concentrator whose address
//! pool is exhausted is no DS-Lite line.

use std::time::Duration;

use atomos_pppoe::negotiation::{self, Event, GivenUp, Negotiator, Output, State};
use atomos_pppoe::ppp::control::{self, code};
use atomos_pppoe::ppp::lcp::PPPOE_MRU;
use atomos_pppoe::ppp::{self, Method, protocol};

use crate::authentication::{Credentials, Policy, Proof, Step};
use crate::ipcp::AddressOptions;
use crate::lcp::LinkOptions;
use crate::{Action, Fact, Failure, Notice, Packet, Protocol, Randomness, Timer, escaped};

/// Echo-Requests of the full size sent before a larger payload is given up
/// (RFC 4638 section 5.2).
const PROBES: u8 = 3;

/// How long the concentrator is given to challenge, or to answer our
/// response, before the method is taken to be unanswered: as long as LCP
/// gives an unanswered request.
pub(crate) const AUTHENTICATION_WAIT: Duration = Duration::from_secs(30);

/// The phases (RFC 1661 section 3.2) of a link that is not dead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// LCP is negotiating.
    Establish,
    /// The method agreed is running.
    Authenticate,
    /// The network control protocols run.
    Network,
}

/// How the link is watched once LCP is open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Watch {
    /// How long nothing may be received before an Echo-Request is sent.
    pub interval: Duration,
    /// Echo-Requests in a row unanswered after which the line is dead.
    pub failures: u8,
}

/// The echo's state.
#[derive(Debug, Default)]
struct Echo {
    /// Echo-Requests sent since the last reply or traffic.
    outstanding: u8,
    /// Echo-Requests sent in this session while none was ever answered:
    /// traffic does not reset it, so a concentrator that answers none is
    /// found across a line's idle spells.
    unanswered: u8,
    /// Whether any was answered in this session.
    answered: bool,
    /// Whether echoes are off: the concentrator rejects or ignores them.
    off: bool,
}

/// The probe of a larger payload (RFC 4638 section 5.2): its last
/// Echo-Request's identifier, and how many were sent.
#[derive(Debug, Clone, Copy)]
struct Probe {
    identifier: u8,
    sent: u8,
}

/// One session's PPP link.
#[derive(Debug)]
pub(crate) struct Link {
    lcp: Negotiator<LinkOptions>,
    ipcp: Negotiator<AddressOptions>,
    phase: Phase,
    /// The method's exchange, kept through the network phase, where the
    /// concentrator may challenge again.
    proof: Option<Proof>,
    watch: Watch,
    echo: Echo,
    probe: Option<Probe>,
    /// Why the link is ending, where that was decided or said.
    cause: Option<Failure>,
    /// Whether IPCP was opened: the session carried IP.
    carried: bool,
    /// Whether IPv4 is said open and not yet withdrawn.
    said: bool,
    /// Whether the concentrator offered IPv6CP in this session.
    ipv6_offered: bool,
    /// Why it is over, once it is: LCP finished, or the session under it
    /// ended.
    over: Option<Failure>,
    /// The Restart timer's first period: two round trips and a little.
    initial: Duration,
    /// The period PAP's request is sent again after, doubling from
    /// `initial` as the Restart timer does.
    resend: Duration,
}

impl Link {
    /// The link of a session whose MRU may be `limit`, judging the method
    /// by `policy`, watched as `watch` says, its Restart timers beginning
    /// at `initial`, its magic number drawn from `random`: LCP opened over
    /// the session, which is up.
    pub(crate) fn open(
        limit: u16,
        policy: Policy,
        watch: Watch,
        initial: Duration,
        random: &mut dyn Randomness,
        actions: &mut Vec<Action>,
    ) -> Self {
        let mut lcp = Negotiator::new(LinkOptions::new(limit, policy, random));
        lcp.set_initial(initial);
        let mut link = Self {
            lcp,
            ipcp: started(initial),
            phase: Phase::Establish,
            proof: None,
            watch,
            echo: Echo::default(),
            probe: None,
            cause: None,
            carried: false,
            said: false,
            ipv6_offered: false,
            over: None,
            initial,
            resend: initial,
        };
        let mut outputs = link.lcp.event(Event::Open);
        outputs.extend(link.lcp.event(Event::Up));
        // Nothing is proved before LCP is open: no credentials are asked.
        link.lcp_outputs(outputs, None, actions);
        link
    }

    /// Why the link is over, once it is.
    pub(crate) fn over(&self) -> Option<&Failure> {
        self.over.as_ref()
    }

    /// Whether IPCP was opened.
    pub(crate) fn carried(&self) -> bool {
        self.carried
    }

    /// The link is not wanted: LCP closed, which ends it once the
    /// concentrator acknowledged the Terminate-Request, or Max-Terminate of
    /// them went unanswered.
    pub(crate) fn close(&mut self, cause: Failure, actions: &mut Vec<Action>) {
        // A Stop outranks whatever was closing the link already: a link
        // closing to renew, or after the concentrator's request, ends
        // stopped and is not dialled again.
        if cause == Failure::Stopped {
            self.cause = Some(cause);
        } else {
            self.cause.get_or_insert(cause);
        }
        let outputs = self.lcp.event(Event::Close);
        self.lcp_outputs(outputs, None, actions);
    }

    /// The session renewed: one Terminate-Request, waited for `wait`, and
    /// the link over -- the concentrator that does not answer it in that
    /// time is not waited for.
    pub(crate) fn renew(&mut self, wait: Duration, actions: &mut Vec<Action>) {
        self.lcp.set_most_terminate(1);
        self.lcp.set_initial(wait);
        self.close(Failure::Renewed, actions);
    }

    /// The session under the link ended: LCP down, and the link over at
    /// once with `failure`.
    pub(crate) fn lower_down(&mut self, failure: Failure, actions: &mut Vec<Action>) {
        self.cause.get_or_insert(failure);
        let outputs = self.lcp.event(Event::Down);
        self.lcp_outputs(outputs, None, actions);
        self.end(actions);
    }

    /// The link over: every timer of its stopped, its failure kept.
    fn end(&mut self, actions: &mut Vec<Action>) {
        for timer in [
            Timer::Restart(Protocol::Lcp),
            Timer::Restart(Protocol::Ipcp),
            Timer::Authentication,
            Timer::Echo,
            Timer::Probe,
        ] {
            actions.push(Action::Disarm(timer));
        }
        // A method the concentrator insisted on and the policy refused is
        // what a failed negotiation names, however it then ended (A-7).
        // One refused on the way to an LCP that opened is forgotten when
        // LCP leaves Opened (`renegotiated`), before this is read.
        let refused = self.lcp.options().policy().failure();
        let failure = match (self.cause.take(), refused) {
            // Asked for: a Stop, then a renewal, whatever else was the
            // matter.
            (Some(Failure::Stopped), _) => Failure::Stopped,
            (Some(Failure::Renewed), _) => Failure::Renewed,
            (_, Some(refused)) => refused,
            // IPv4 refused, and IPv6CP offered -- before, or while the link
            // closed: a DS-Lite line.
            (
                Some(Failure::Rejected {
                    protocol: Protocol::Ipcp,
                }),
                None,
            ) if self.ipv6_offered => Failure::Ipv6Only,
            (Some(cause), None) => cause,
            (None, None) => self.lcp_failure(),
        };
        self.over = Some(failure);
    }

    /// Why LCP ended where nothing said why: how it was given up.
    fn lcp_failure(&self) -> Failure {
        let protocol = Protocol::Lcp;
        match self.lcp.given_up() {
            Some(GivenUp::Unconverged) => Failure::Unconverged { protocol },
            Some(GivenUp::Rejected) => Failure::Rejected { protocol },
            Some(GivenUp::Unanswered) | None => Failure::Unanswered { protocol },
        }
    }

    /// A PPP packet of the session, `random` drawing a fresh magic number
    /// should LCP need one.
    pub(crate) fn receive(
        &mut self,
        packet: &[u8],
        credentials: &Credentials,
        age: Duration,
        random: &mut dyn Randomness,
        actions: &mut Vec<Action>,
    ) {
        let (protocol, information) = match ppp::read(packet) {
            Ok(ppp::Packet {
                protocol,
                information,
            }) => (protocol, information),
            Err(ppp::Error::Protocol { .. }) => return self.protocol_reject(packet, actions),
            Err(ppp::Error::Short { .. }) => return,
        };
        let opened = self.lcp.state() == State::Opened;
        if protocol == protocol::IPV6CP && !self.ipv6_offered {
            // Offered: noted once, and Protocol-Rejected below.
            self.ipv6_offered = true;
            actions.push(Action::Report(Fact::Noted(Notice::Ipv6Offered)));
        }
        match protocol {
            protocol::LCP => self.lcp_packet(information, credentials, age, random, actions),
            protocol::PAP | protocol::CHAP if opened => {
                self.authentication(protocol, information, credentials, actions);
            }
            protocol::IPCP if opened => {
                if self.phase == Phase::Network {
                    self.network(information, actions);
                }
            }
            // Traffic of the networks, where a driver hands it over: not
            // the link's to read.
            protocol::IPV4 | protocol::IPV6 => {}
            _ => self.protocol_reject(packet, actions),
        }
    }

    /// `packet`, of a protocol the link does not speak, Protocol-Rejected
    /// once LCP is open: its protocol field and information as they came,
    /// as much of them as the concentrator receives less the
    /// Protocol-Reject's own header (RFC 1661 section 5.7).
    fn protocol_reject(&mut self, packet: &[u8], actions: &mut Vec<Action>) {
        if self.lcp.state() != State::Opened {
            return;
        }
        let most = usize::from(self.lcp.options().mtu()) - 4;
        let rejected = packet.get(..most).unwrap_or(packet);
        let identifier = self.lcp.identifier();
        let reject = control::write(code::PROTOCOL_REJECT, identifier, rejected);
        actions.push(send(protocol::LCP, &reject));
    }

    /// A timer of the link's expired, `random` drawing what the watch's
    /// needs.
    pub(crate) fn expired(
        &mut self,
        timer: Timer,
        credentials: &Credentials,
        random: &mut dyn Randomness,
        actions: &mut Vec<Action>,
    ) {
        match timer {
            Timer::Restart(Protocol::Lcp) => {
                let outputs = self.lcp.expired();
                self.lcp_outputs(outputs, Some(credentials), actions);
            }
            Timer::Restart(Protocol::Ipcp) => {
                let outputs = self.ipcp.expired();
                self.ncp_outputs(outputs, actions);
            }
            Timer::Authentication => self.authentication_expired(credentials, actions),
            Timer::Probe => {
                if let Some(probe) = self.probe {
                    if probe.sent >= PROBES {
                        self.probe = None;
                        actions.push(Action::Report(Fact::Noted(Notice::LargerPayloadRefused)));
                    } else {
                        self.probe_sent(probe.sent + 1, actions);
                    }
                }
            }
            Timer::Echo => self.echo_due(Duration::MAX, random, actions),
            // Discovery's and the session's: none of the link's.
            Timer::Discovery | Timer::Offers | Timer::Stable | Timer::Redial => {}
        }
    }

    /// The watch's interval passed, nothing having been received for
    /// `idle`: an Echo-Request, where the line was idle that long, `random`
    /// drawing a fresh magic number should the link be found looped back.
    pub(crate) fn echo_due(
        &mut self,
        idle: Duration,
        random: &mut dyn Randomness,
        actions: &mut Vec<Action>,
    ) {
        self.lcp.options_mut().draw(random);
        if self.echo.off || self.lcp.state() != State::Opened {
            return;
        }
        if idle < self.watch.interval {
            // Traffic flows. As many echoes unanswered over the session as
            // declare a line dead, none ever answered, and the line alive
            // all the same: a concentrator that answers none (quirk Q-9).
            // One reply lost is no such sign.
            if self.echo.unanswered >= self.watch.failures && !self.echo.answered {
                self.echo.off = true;
                actions.push(Action::Disarm(Timer::Echo));
                actions.push(Action::Report(Fact::Noted(Notice::EchoesUnanswered)));
                return;
            }
            self.echo.outstanding = 0;
        } else if self.echo.outstanding >= self.watch.failures {
            self.lower_down(Failure::LineDead, actions);
            return;
        } else {
            let identifier = self.lcp.identifier();
            let magic = self.lcp.options().magic().to_be_bytes();
            let request = control::write(code::ECHO_REQUEST, identifier, &magic);
            actions.push(send(protocol::LCP, &request));
            self.echo.outstanding += 1;
            self.echo.unanswered = self.echo.unanswered.saturating_add(1);
        }
        actions.push(Action::Arm(Timer::Echo, self.watch.interval));
    }

    /// An LCP packet, judged with fresh magic numbers from `random`.
    fn lcp_packet(
        &mut self,
        information: &[u8],
        credentials: &Credentials,
        age: Duration,
        random: &mut dyn Randomness,
        actions: &mut Vec<Action>,
    ) {
        let Ok(packet) = control::read(information) else {
            return;
        };
        self.lcp.options_mut().draw(random);
        let opened = self.lcp.state() == State::Opened;
        match packet.code {
            // Only in Opened does the request end the link (RFC 1661's
            // table: tld, zrc, sta); while negotiating it is answered and
            // the negotiation goes on.
            code::TERMINATE_REQUEST if opened && self.cause.is_none() => {
                self.cause = Some(Failure::Terminated {
                    message: escaped(packet.data),
                });
            }
            code::CODE_REJECT if packet.data.first() == Some(&code::ECHO_REQUEST.byte()) => {
                self.echo.off = true;
                actions.push(Action::Disarm(Timer::Echo));
                actions.push(Action::Report(Fact::Noted(Notice::EchoRejected)));
            }
            code::PROTOCOL_REJECT if opened => return self.protocol_rejected(packet.data, actions),
            code::ECHO_REQUEST if opened => return self.echo_request(packet, actions),
            code::ECHO_REPLY if opened => return self.echo_reply(packet, actions),
            code::IDENTIFICATION if opened => {
                let message = escaped(packet.data.get(4..).unwrap_or_default());
                actions.push(Action::Report(Fact::Noted(Notice::Identification {
                    message,
                })));
                return;
            }
            code::TIME_REMAINING if opened => {
                if let Some(seconds) = packet.data.get(4..8) {
                    let seconds =
                        u32::from_be_bytes([seconds[0], seconds[1], seconds[2], seconds[3]]);
                    let message = escaped(packet.data.get(8..).unwrap_or_default());
                    actions.push(Action::Report(Fact::Noted(Notice::TimeRemaining {
                        age,
                        seconds,
                        message,
                    })));
                }
                return;
            }
            // LCP's own codes outside Opened are discarded (RFC 1661
            // section 5.8): none of them is an unknown code. The
            // concentrator listens all the same.
            code::PROTOCOL_REJECT
            | code::ECHO_REQUEST
            | code::ECHO_REPLY
            | code::DISCARD_REQUEST
            | code::IDENTIFICATION
            | code::TIME_REMAINING => return self.lcp.heard(),
            _ => {}
        }
        let outputs = self.lcp.receive(packet, false);
        self.lcp_outputs(outputs, Some(credentials), actions);
        // Our magic number, back in the concentrator's request or Nak.
        if self.lcp.options().looped() && self.cause.is_none() {
            self.close(Failure::LoopedBack, actions);
        }
    }

    /// Whether an echo's data begins with our own magic number.
    fn magic_is_ours(&self, data: &[u8]) -> bool {
        let magic = self.lcp.options().magic();
        magic != 0 && data.get(..4) == Some(&magic.to_be_bytes()[..])
    }

    /// One more sign of a looped-back link, and the link closed where there
    /// were enough.
    fn loop_seen(&mut self, actions: &mut Vec<Action>) {
        self.lcp.options_mut().loop_seen();
        if self.lcp.options().looped() && self.cause.is_none() {
            self.close(Failure::LoopedBack, actions);
        }
    }

    /// An Echo-Request, answered with our magic number and its data -- or,
    /// carrying our own, a sign of a loop.
    fn echo_request(&mut self, packet: control::Packet<'_>, actions: &mut Vec<Action>) {
        if self.magic_is_ours(packet.data) {
            return self.loop_seen(actions);
        }
        let magic = self.lcp.options().magic().to_be_bytes();
        let data = [&magic[..], packet.data.get(4..).unwrap_or_default()].concat();
        let reply = control::write(code::ECHO_REPLY, packet.identifier, &data);
        actions.extend(
            self.lcp
                .echo()
                .into_iter()
                .filter(|output| *output == Output::EchoReply)
                .map(|_| send(protocol::LCP, &reply)),
        );
    }

    /// An Echo-Reply: an answer to the watch, or to the probe.
    fn echo_reply(&mut self, packet: control::Packet<'_>, actions: &mut Vec<Action>) {
        let _ = self.lcp.echo();
        if self.magic_is_ours(packet.data) {
            return self.loop_seen(actions);
        }
        let full = usize::from(self.lcp.options().mtu()) - 4;
        if let Some(probe) = self.probe
            && probe.identifier == packet.identifier
            && packet.data.len() == full
        {
            self.probe = None;
            actions.push(Action::Disarm(Timer::Probe));
            let mtu = self.lcp.options().mtu();
            self.said_link(mtu, actions);
            return;
        }
        self.echo.outstanding = 0;
        self.echo.answered = true;
    }

    /// The link's MRU, and an MTU of `mtu`.
    fn said_link(&self, mtu: u16, actions: &mut Vec<Action>) {
        let mru = self.lcp.options().mru();
        actions.push(Action::Report(Fact::Link { mru, mtu }));
    }

    /// The probe's Echo-Request, the `sent`th: as long as the MTU RFC 4638
    /// agreed, our magic number and nought after it.
    fn probe_sent(&mut self, sent: u8, actions: &mut Vec<Action>) {
        let identifier = self.lcp.identifier();
        let mut data = vec![0; usize::from(self.lcp.options().mtu()) - 4];
        data[..4].copy_from_slice(&self.lcp.options().magic().to_be_bytes());
        let request = control::write(code::ECHO_REQUEST, identifier, &data);
        actions.push(send(protocol::LCP, &request));
        actions.push(Action::Arm(Timer::Probe, negotiation::RESTART));
        self.probe = Some(Probe { identifier, sent });
    }

    /// The concentrator's Protocol-Reject of `data`'s protocol.
    fn protocol_rejected(&mut self, data: &[u8], actions: &mut Vec<Action>) {
        let Some(rejected) = data
            .first_chunk::<2>()
            .and_then(|bytes| ppp::Protocol::new(u16::from_be_bytes(*bytes)))
        else {
            return;
        };
        match rejected {
            protocol::IPCP => {
                let outputs = self.ipcp.reject(true);
                self.ncp_outputs(outputs, actions);
            }
            protocol::LCP | protocol::PAP | protocol::CHAP => {
                let outputs = self.lcp.reject(true);
                self.lcp_outputs(outputs, None, actions);
            }
            _ => {}
        }
    }

    /// What LCP's automaton asked for, done; `credentials` where a packet
    /// or a timer made it, which may open LCP and start the method.
    fn lcp_outputs(
        &mut self,
        outputs: Vec<Output>,
        credentials: Option<&Credentials>,
        actions: &mut Vec<Action>,
    ) {
        for output in outputs {
            match output {
                Output::Send(packet) => actions.push(send(protocol::LCP, &packet)),
                Output::Arm(period) => {
                    actions.push(Action::Arm(Timer::Restart(Protocol::Lcp), period));
                }
                Output::Disarm => actions.push(Action::Disarm(Timer::Restart(Protocol::Lcp))),
                Output::Up => self.lcp_up(credentials, actions),
                Output::Down => self.lcp_down(actions),
                Output::Finished => self.end(actions),
                Output::Started | Output::EchoReply => {}
            }
        }
    }

    /// LCP is open: the method agreed is run -- or, where the concentrator
    /// asked for none, the networks opened -- and the watch and the probe
    /// begun.
    fn lcp_up(&mut self, credentials: Option<&Credentials>, actions: &mut Vec<Action>) {
        let mtu = self.lcp.options().mtu();
        // A Code-Reject quotes no more than the concentrator receives.
        self.lcp.set_peer_mru(mtu);
        self.ipcp.set_peer_mru(mtu);
        self.said_link(mtu.min(PPPOE_MRU), actions);
        if !self.echo.off {
            actions.push(Action::Arm(Timer::Echo, self.watch.interval));
        }
        if mtu > PPPOE_MRU {
            self.probe_sent(1, actions);
        }
        match (self.lcp.options().method(), credentials) {
            (Some(Method::Pap), Some(credentials)) => {
                let identifier = self.lcp.identifier();
                let (proof, request) = Proof::pap(credentials, identifier);
                actions.push(Action::SendPpp(request));
                self.resend = self.initial;
                actions.push(Action::Arm(Timer::Authentication, self.resend));
                self.proof = Some(proof);
                self.phase = Phase::Authenticate;
            }
            (Some(_), _) => {
                actions.push(Action::Arm(Timer::Authentication, AUTHENTICATION_WAIT));
                self.proof = Some(Proof::chap());
                self.phase = Phase::Authenticate;
            }
            (None, _) => {
                actions.push(Action::Report(Fact::Authenticated {
                    method: None,
                    message: String::new(),
                }));
                self.network_phase(actions);
            }
        }
    }

    /// LCP went down -- the concentrator asked to negotiate again, or the
    /// link is ending: the networks with it, the method and the watch
    /// stopped, and what was agreed forgotten.
    fn lcp_down(&mut self, actions: &mut Vec<Action>) {
        let outputs = self.ipcp.event(Event::Down);
        self.ncp_outputs(outputs, actions);
        for timer in [
            Timer::Restart(Protocol::Ipcp),
            Timer::Authentication,
            Timer::Echo,
            Timer::Probe,
        ] {
            actions.push(Action::Disarm(timer));
        }
        self.ipcp = started(self.initial);
        self.phase = Phase::Establish;
        self.proof = None;
        self.probe = None;
        self.echo.outstanding = 0;
    }

    /// The method proved us: IPCP opened.
    fn network_phase(&mut self, actions: &mut Vec<Action>) {
        self.phase = Phase::Network;
        let mut outputs = self.ipcp.event(Event::Open);
        outputs.extend(self.ipcp.event(Event::Up));
        self.ncp_outputs(outputs, actions);
    }

    /// A packet of the method's protocol: the method agreed alone is
    /// answered.
    fn authentication(
        &mut self,
        protocol: ppp::Protocol,
        information: &[u8],
        credentials: &Credentials,
        actions: &mut Vec<Action>,
    ) {
        let Ok(packet) = control::read(information) else {
            return;
        };
        let method = self.lcp.options().method();
        let step = self.proof.as_mut().map_or(Step::Wait, |proof| {
            proof.answer(protocol, credentials, &packet)
        });
        match step {
            Step::Wait => {}
            Step::Send(packet) => {
                actions.push(send(protocol, &packet));
                if self.phase == Phase::Authenticate {
                    actions.push(Action::Arm(Timer::Authentication, AUTHENTICATION_WAIT));
                }
            }
            Step::Accepted(message) => {
                actions.push(Action::Disarm(Timer::Authentication));
                if self.phase == Phase::Authenticate {
                    actions.push(Action::Report(Fact::Authenticated {
                        method,
                        message: escaped(&message),
                    }));
                    self.network_phase(actions);
                }
            }
            Step::Refused(failure) => {
                actions.push(Action::Disarm(Timer::Authentication));
                self.close(failure, actions);
            }
        }
    }

    /// The method went unanswered for its wait: PAP's request sent again,
    /// up to Max-Configure times, or the link closed.
    fn authentication_expired(&mut self, credentials: &Credentials, actions: &mut Vec<Action>) {
        // A timer that expired after the method succeeded sends nothing.
        let (Phase::Authenticate, Some(proof), Some(method)) =
            (self.phase, self.proof.as_mut(), self.lcp.options().method())
        else {
            return;
        };
        if let Some(request) = proof.again(credentials, negotiation::MAX_CONFIGURE) {
            actions.push(Action::SendPpp(request));
            self.resend = self.resend.saturating_mul(2).min(negotiation::RESTART);
            actions.push(Action::Arm(Timer::Authentication, self.resend));
            return;
        }
        self.close(Failure::AuthenticationUnanswered { method }, actions);
    }

    /// A packet of IPCP: a Configure-Reject of its IP-Address refuses
    /// IPv4, which ends the link.
    fn network(&mut self, information: &[u8], actions: &mut Vec<Action>) {
        let Ok(packet) = control::read(information) else {
            return;
        };
        // An NCP knows the codes up to Code-Reject alone.
        let outputs = self.ipcp.receive(packet, false);
        self.ncp_outputs(outputs, actions);
        if self.ipcp.options().address_refused() && self.cause.is_none() {
            self.close(
                Failure::Rejected {
                    protocol: Protocol::Ipcp,
                },
                actions,
            );
        }
    }

    /// What IPCP's automaton asked for, done.
    fn ncp_outputs(&mut self, outputs: Vec<Output>, actions: &mut Vec<Action>) {
        for output in outputs {
            match output {
                Output::Send(packet) => actions.push(send(protocol::IPCP, &packet)),
                Output::Arm(period) => {
                    actions.push(Action::Arm(Timer::Restart(Protocol::Ipcp), period));
                }
                Output::Disarm => actions.push(Action::Disarm(Timer::Restart(Protocol::Ipcp))),
                Output::Up => self.ncp_up(actions),
                Output::Down => {
                    // What was never said open is not withdrawn.
                    if self.said {
                        self.said = false;
                        actions.push(Action::Report(Fact::Withdrawn));
                    }
                }
                Output::Finished => self.ncp_finished(actions),
                Output::Started | Output::EchoReply => {}
            }
        }
    }

    /// IPCP is up: what it agreed, said -- or, where it left us no address
    /// a host can have, closed.
    fn ncp_up(&mut self, actions: &mut Vec<Action>) {
        if let Some(agreed) = self.ipcp.options().agreed() {
            self.carried = true;
            self.said = true;
            actions.push(Action::Report(Fact::Ipv4(agreed)));
        } else {
            let outputs = self.ipcp.event(Event::Close);
            self.ncp_outputs(outputs, actions);
        }
    }

    /// IPCP finished -- given up, rejected, or closed for want of an
    /// address: the link ends, as no network is left.
    fn ncp_finished(&mut self, actions: &mut Vec<Action>) {
        let protocol = Protocol::Ipcp;
        let failure = match self.ipcp.given_up() {
            Some(GivenUp::Unanswered) => Failure::Unanswered { protocol },
            Some(GivenUp::Unconverged) => Failure::Unconverged { protocol },
            Some(GivenUp::Rejected) => Failure::Rejected { protocol },
            None => Failure::NoNetwork,
        };
        self.close(failure, actions);
    }
}

/// `packet` of `protocol`, to send into the session.
fn send(protocol: ppp::Protocol, packet: &[u8]) -> Action {
    Action::SendPpp(Packet::new(ppp::write(protocol, packet)))
}

/// IPCP's automaton, its Restart timer beginning at `initial`.
fn started(initial: Duration) -> Negotiator<AddressOptions> {
    let mut negotiator = Negotiator::new(AddressOptions::new());
    negotiator.set_initial(initial);
    negotiator
}
