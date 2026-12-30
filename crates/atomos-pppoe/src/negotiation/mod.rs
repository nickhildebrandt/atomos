// SPDX-License-Identifier: Apache-2.0

//! The option negotiation automaton of RFC 1661 section 4, which LCP and
//! every network control protocol run: its ten states, sixteen events and
//! thirteen actions, the transition table as the RFC prints it
//! ([`transition`]), and a [`Negotiator`] that runs it for one protocol --
//! its counters, its timer, its packets -- around the options of its own
//! that [`Options`] judges.
//!
//! The table is the RFC's without its three options: no restart on Open
//! in Stopped or Opened ("r"), no passive wait ("p": a Stopped state
//! stays one), and crossed connections ("x") taken as the table has them.
//! One bound is the implementation's own, as pppd's are: a negotiation
//! that has not converged after [`MOST_EXCHANGES`] requests and refusals
//! is given up as the Restart timer's last expiry gives it up (TO-) -- the
//! RFC bounds the requests a silent peer is sent, and the Configure-Naks
//! sent to a peer, but not the requests a peer that answers every one
//! with a Configure-Nak is sent: a loop a broken or hostile concentrator
//! can hold a link in for ever.
//!
//! One retransmission comes early, and by the table's own row: where the
//! Restart timer has already expired on a request of ours in Req-Sent, the
//! peer's first Configure-Request is answered and followed at once by the
//! TO+ the timer would have brought. A concentrator that starts its PPP
//! side after its PADS -- rp-pppoe's `pppoe-server` forks a `pppd` -- drops
//! the requests sent before it listens, and its own request is the first
//! sign that it does: waiting out a doubled timer then cost the lab 400 ms
//! a session (measurement 0134). RFC 1661 section 5.1 lets a request be
//! sent again at any time; it goes with a new identifier, so the Ack of an
//! earlier one is no Ack of it, and the counter bounds it as any TO+. Its
//! cost: a peer that began to listen within a one-way delay of our expiry
//! Acks the earlier request too, and the later one, reaching it Opened,
//! makes it negotiate once more -- a round trip, before authentication.
//!
//! In Opened, a Configure-Ack, -Nak or -Reject answers a request answered
//! already: it is discarded, as RFC 1661 sections 5.2 to 5.4 discard a
//! reply that is not to the last request, and as pppd does -- where the
//! table's RCA and RCN would take an open layer down for a stray packet.
//!
//! The client's options are its own crate's; the access concentrator's,
//! the other end of the line, are [`concentrator`]'s: one automaton for
//! both, so that the provider a test dials negotiates by the same table as
//! the machine that dials it.

pub mod concentrator;

use std::time::Duration;

use crate::ppp::control::{self, Code, code};
use crate::ppp::lcp::PPPOE_MRU;
use crate::ppp::options::{self, ConfigurationOption};

/// The Restart timer's period (RFC 1661 section 4.6).
pub const RESTART: Duration = Duration::from_secs(3);

/// Terminate-Requests sent without a Terminate-Ack (RFC 1661 section 4.6).
pub const MAX_TERMINATE: u8 = 2;

/// Configure-Requests sent without an answer (RFC 1661 section 4.6).
pub const MAX_CONFIGURE: u8 = 10;

/// Configure-Naks sent without a Configure-Ack, after which a Nak is a
/// Reject (RFC 1661 section 4.6).
pub const MAX_FAILURE: u8 = 5;

/// Requests and refusals of one negotiation, sent before it converges,
/// after which it is given up: three times what a silent peer is sent.
pub const MOST_EXCHANGES: u8 = 3 * MAX_CONFIGURE;

/// The automaton's states (RFC 1661 section 4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum State {
    /// 0: the lower layer is down, and nobody asked for the link.
    Initial,
    /// 1: asked for, the lower layer not up yet.
    Starting,
    /// 2: the lower layer is up, and the link not asked for.
    Closed,
    /// 3: given up, or ended by the peer: waiting.
    Stopped,
    /// 4: a Terminate-Request sent, the link not wanted.
    Closing,
    /// 5: a Terminate-Request sent or answered, the link wanted.
    Stopping,
    /// 6: our Configure-Request sent.
    RequestSent,
    /// 7: our Configure-Request acknowledged.
    AckReceived,
    /// 8: the peer's Configure-Request acknowledged.
    AckSent,
    /// 9: both acknowledged: the layer is up.
    Opened,
}

/// The automaton's events (RFC 1661 section 4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Event {
    /// Up: the lower layer is ready.
    Up,
    /// Down: the lower layer is gone.
    Down,
    /// Open: the link is wanted.
    Open,
    /// Close: the link is not wanted.
    Close,
    /// TO+: the Restart timer expired, and the counter is above nought.
    TimeoutWithCount,
    /// TO-: the Restart timer expired, and the counter is nought.
    TimeoutExhausted,
    /// RCR+: a Configure-Request every option of which is acceptable.
    GoodRequest,
    /// RCR-: a Configure-Request with an option to Nak or Reject.
    BadRequest,
    /// RCA: a Configure-Ack of our request.
    Ack,
    /// RCN: a Configure-Nak or -Reject of our request.
    Nak,
    /// RTR: a Terminate-Request.
    TerminateRequest,
    /// RTA: a Terminate-Ack.
    TerminateAck,
    /// RUC: a packet of a code we do not know.
    UnknownCode,
    /// RXJ+: a Code-Reject or Protocol-Reject of what the link does without.
    PermittedReject,
    /// RXJ-: a Code-Reject or Protocol-Reject of what the link cannot do
    /// without.
    CatastrophicReject,
    /// RXR: an Echo-Request, Echo-Reply or Discard-Request.
    Echo,
}

/// The automaton's actions (RFC 1661 section 4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Act {
    /// tlu: This-Layer-Up.
    ThisLayerUp,
    /// tld: This-Layer-Down.
    ThisLayerDown,
    /// tls: This-Layer-Started.
    ThisLayerStarted,
    /// tlf: This-Layer-Finished.
    ThisLayerFinished,
    /// irc: Initialize-Restart-Count.
    InitialiseRestartCount,
    /// zrc: Zero-Restart-Count.
    ZeroRestartCount,
    /// scr: Send-Configure-Request.
    SendConfigureRequest,
    /// sca: Send-Configure-Ack.
    SendConfigureAck,
    /// scn: Send-Configure-Nak (or -Reject).
    SendConfigureNak,
    /// str: Send-Terminate-Request.
    SendTerminateRequest,
    /// sta: Send-Terminate-Ack.
    SendTerminateAck,
    /// scj: Send-Code-Reject.
    SendCodeReject,
    /// ser: Send-Echo-Reply.
    SendEchoReply,
}

/// What `event` does in `state`: the actions, in the table's order, and
/// the state after them -- or `None` where the table has "-": an event
/// that cannot happen there, which changes nothing.
#[expect(
    clippy::match_same_arms,
    reason = "the RFC's table, cell by cell: two cells that agree are two cells"
)]
#[must_use]
pub fn transition(state: State, event: Event) -> Option<(&'static [Act], State)> {
    use Act::{
        InitialiseRestartCount as Irc, SendCodeReject as Scj, SendConfigureAck as Sca,
        SendConfigureNak as Scn, SendConfigureRequest as Scr, SendEchoReply as Ser,
        SendTerminateAck as Sta, SendTerminateRequest as Str, ThisLayerDown as Tld,
        ThisLayerFinished as Tlf, ThisLayerStarted as Tls, ThisLayerUp as Tlu,
        ZeroRestartCount as Zrc,
    };
    use Event::{
        Ack, BadRequest, CatastrophicReject, Close, Down, Echo, GoodRequest, Nak, Open,
        PermittedReject, TerminateAck, TerminateRequest, TimeoutExhausted, TimeoutWithCount,
        UnknownCode, Up,
    };
    use State::{
        AckReceived, AckSent, Closed, Closing, Initial, Opened, RequestSent, Starting, Stopped,
        Stopping,
    };
    Some(match (state, event) {
        // Initial and Starting: the lower layer is down.
        (Initial, Up) => (&[], Closed),
        (Initial, Open) => (&[Tls], Starting),
        (Initial, Close) => (&[], Initial),
        (Starting, Up) => (&[Irc, Scr], RequestSent),
        (Starting, Open) => (&[], Starting),
        (Starting, Close) => (&[Tlf], Initial),
        (Initial | Starting, _) => return None,
        // Every state with the lower layer up: Down, and what is the same
        // in every one of them.
        (Closed | Closing, Down) => (&[], Initial),
        (Stopped, Down) => (&[Tls], Starting),
        (Stopping | RequestSent | AckReceived | AckSent, Down) => (&[], Starting),
        (Opened, Down) => (&[Tld], Starting),
        (_, Up) => return None,
        (Closed | Stopped | Closing | Stopping, UnknownCode) => (&[Scj], state),
        (RequestSent | AckSent | AckReceived | Opened, UnknownCode) => (&[Scj], state),
        (AckReceived, PermittedReject) => (&[], RequestSent),
        (_, PermittedReject) => (&[], state),
        // Closed: the link not wanted.
        (Closed, Open) => (&[Irc, Scr], RequestSent),
        (Closed, Close) => (&[], Closed),
        (Closed, GoodRequest | BadRequest | Ack | Nak | TerminateRequest) => (&[Sta], Closed),
        (Closed, TerminateAck | Echo) => (&[], Closed),
        (Closed, CatastrophicReject) => (&[Tlf], Closed),
        // Stopped: given up, waiting.
        (Stopped, Open) => (&[], Stopped),
        (Stopped, Close) => (&[], Closed),
        (Stopped, GoodRequest) => (&[Irc, Scr, Sca], AckSent),
        (Stopped, BadRequest) => (&[Irc, Scr, Scn], RequestSent),
        (Stopped, Ack | Nak | TerminateRequest) => (&[Sta], Stopped),
        (Stopped, TerminateAck | Echo) => (&[], Stopped),
        (Stopped, CatastrophicReject) => (&[Tlf], Stopped),
        // Closing and Stopping: a Terminate-Request sent.
        (Closing, Open) => (&[], Stopping),
        (Closing, Close) => (&[], Closing),
        (Stopping, Open) => (&[], Stopping),
        (Stopping, Close) => (&[], Closing),
        (Closing | Stopping, TimeoutWithCount) => (&[Str], state),
        (Closing, TimeoutExhausted | TerminateAck | CatastrophicReject) => (&[Tlf], Closed),
        (Stopping, TimeoutExhausted | TerminateAck | CatastrophicReject) => (&[Tlf], Stopped),
        (Closing | Stopping, GoodRequest | BadRequest | Ack | Nak | Echo) => (&[], state),
        (Closing | Stopping, TerminateRequest) => (&[Sta], state),
        // Closed, Stopped, Closing and Stopping know no timer.
        (Closed | Stopped, TimeoutWithCount | TimeoutExhausted) => return None,
        // Request-Sent, Ack-Received and Ack-Sent: negotiating.
        (RequestSent | AckReceived | AckSent, Open) => (&[], state),
        (RequestSent | AckReceived | AckSent, Close) => (&[Irc, Str], Closing),
        (RequestSent | AckReceived, TimeoutWithCount) => (&[Scr], RequestSent),
        (AckSent, TimeoutWithCount) => (&[Scr], AckSent),
        (RequestSent | AckReceived | AckSent, TimeoutExhausted | CatastrophicReject) => {
            (&[Tlf], Stopped)
        }
        (RequestSent | AckSent, GoodRequest) => (&[Sca], AckSent),
        (AckReceived, GoodRequest) => (&[Sca, Tlu], Opened),
        (RequestSent | AckSent, BadRequest) => (&[Scn], RequestSent),
        (AckReceived, BadRequest) => (&[Scn], AckReceived),
        (RequestSent, Ack) => (&[Irc], AckReceived),
        (AckSent, Ack) => (&[Irc, Tlu], Opened),
        (AckReceived, Ack | Nak) => (&[Scr], RequestSent),
        (RequestSent, Nak) => (&[Irc, Scr], RequestSent),
        (AckSent, Nak) => (&[Irc, Scr], AckSent),
        (RequestSent | AckReceived | AckSent, TerminateRequest) => (&[Sta], RequestSent),
        (RequestSent | AckReceived, TerminateAck) => (&[], RequestSent),
        (AckSent, TerminateAck) => (&[], AckSent),
        (RequestSent | AckReceived | AckSent, Echo) => (&[], state),
        // Opened: the layer is up.
        (Opened, Open) => (&[], Opened),
        (Opened, Close) => (&[Tld, Irc, Str], Closing),
        (Opened, TimeoutWithCount | TimeoutExhausted) => return None,
        (Opened, GoodRequest) => (&[Tld, Scr, Sca], AckSent),
        (Opened, BadRequest) => (&[Tld, Scr, Scn], RequestSent),
        (Opened, Ack | Nak) => (&[Tld, Scr], RequestSent),
        (Opened, TerminateRequest) => (&[Tld, Zrc, Sta], Stopping),
        (Opened, TerminateAck) => (&[Tld, Scr], RequestSent),
        (Opened, CatastrophicReject) => (&[Tld, Irc, Str], Stopping),
        (Opened, Echo) => (&[Ser], Opened),
    })
}

/// What a negotiator's [`Options`] make of the peer's Configure-Request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Every option acceptable: acknowledged as it came.
    Ack,
    /// Options to have otherwise: these values instead.
    Nak(Vec<u8>),
    /// Options refused: these, as they came.
    Reject(Vec<u8>),
}

impl Verdict {
    /// The verdict on a request of which `rejected` are refused as they
    /// came and each of `naked` -- the option as it came, and the value
    /// suggested instead -- is to be had otherwise: a Reject before any Nak
    /// (RFC 1661 section 5.4), what would be Naked Rejected where
    /// `refusing` (section 4.6), and an Ack where neither is left. The one
    /// rule every [`Options::judge`] answers by.
    #[must_use]
    pub fn of(rejected: Vec<u8>, naked: Vec<(Vec<u8>, Vec<u8>)>, refusing: bool) -> Self {
        if !rejected.is_empty() {
            return Self::Reject(rejected);
        }
        if naked.is_empty() {
            return Self::Ack;
        }
        if refusing {
            return Self::Reject(naked.into_iter().flat_map(|(whole, _)| whole).collect());
        }
        Self::Nak(
            naked
                .into_iter()
                .flat_map(|(_, suggested)| suggested)
                .collect(),
        )
    }
}

/// A protocol's own options: what it asks for, and what it makes of what
/// the peer asks for and answers.
pub trait Options {
    /// The options of our next Configure-Request.
    fn request(&mut self) -> Vec<u8>;
    /// The peer's Configure-Request, judged; `refusing` where Max-Failure
    /// Configure-Naks were sent without an Ack, so that what would be
    /// Naked is Rejected (RFC 1661 section 4.6). An Ack takes the peer's
    /// values.
    fn judge(&mut self, requested: &[ConfigurationOption<'_>], refusing: bool) -> Verdict;
    /// Our request, Naked with these values.
    fn naked(&mut self, suggested: &[ConfigurationOption<'_>]);
    /// Our request, these of its options Rejected.
    fn rejected(&mut self, refused: &[ConfigurationOption<'_>]);
    /// The layer left Opened: what was agreed is forgotten -- before the
    /// peer's new request is judged, where that is what left it.
    fn renegotiated(&mut self) {}
}

/// What a negotiator asks of the layer around it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    /// The control packet to send in its protocol: code, identifier, data.
    Send(Vec<u8>),
    /// Its Restart timer, set to this long from now: no longer than
    /// [`RESTART`], and doubling with each expiry from the period
    /// [`Negotiator::set_initial`] set (RFC 1661 section 4.6).
    Arm(Duration),
    /// Its Restart timer, stopped.
    Disarm,
    /// This-Layer-Up.
    Up,
    /// This-Layer-Down.
    Down,
    /// This-Layer-Started.
    Started,
    /// This-Layer-Finished.
    Finished,
    /// An Echo-Reply is to be sent to the Echo-Request received: LCP's.
    EchoReply,
}

/// Why a negotiation was given up, where it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GivenUp {
    /// The peer answered no request in Max-Configure of them.
    Unanswered,
    /// The peer kept refusing, or asking: [`MOST_EXCHANGES`] passed.
    Unconverged,
    /// The peer rejected what the protocol cannot do without.
    Rejected,
}

/// One protocol's automaton, running: its state, its counters and the
/// packets it sent last, around its own [`Options`].
#[derive(Debug)]
pub struct Negotiator<O> {
    state: State,
    /// The restart counter (RFC 1661 section 4.6).
    restart: u8,
    /// Configure-Naks sent since the last Configure-Ack (Max-Failure).
    naks: u8,
    /// Requests and refusals sent since the layer was last up.
    exchanges: u8,
    /// The identifier of our next request.
    identifier: u8,
    /// Our last Configure-Request: its identifier and options.
    request: Option<(u8, Vec<u8>)>,
    /// Why it was last given up, until it is up again.
    given_up: Option<GivenUp>,
    /// The Restart timer's first period after each initialisation.
    initial: Duration,
    /// Its period now.
    period: Duration,
    /// Terminate-Requests sent without an answer before the layer finishes.
    most_terminate: u8,
    /// The Restart timer expired on a request of ours in Req-Sent, and the
    /// peer has sent nothing since.
    expired: bool,
    /// The most the peer receives: what a Code-Reject quotes no more than
    /// -- until LCP agreed it, what a PPPoE link carries.
    peer_mru: u16,
    options: O,
}

impl<O: Options> Negotiator<O> {
    /// One in the Initial state, around `options`.
    pub fn new(options: O) -> Self {
        Self {
            state: State::Initial,
            restart: 0,
            naks: 0,
            exchanges: 0,
            identifier: 1,
            request: None,
            given_up: None,
            initial: RESTART,
            period: RESTART,
            most_terminate: MAX_TERMINATE,
            expired: false,
            // The peer's MRU until LCP agrees one: what a PPPoE link
            // carries, which a Code-Reject quotes no more than, less its
            // own header (RFC 1661 section 5.6).
            peer_mru: PPPOE_MRU,
            options,
        }
    }

    /// The Restart timer's first period from its next initialisation on,
    /// no longer than [`RESTART`]: RFC 1661 section 4.6 lets it begin
    /// small -- a round trip or two -- and double with each expiry, so that
    /// one lost packet costs a round trip, not three seconds.
    pub fn set_initial(&mut self, initial: Duration) {
        self.initial = initial.min(RESTART);
    }

    /// Terminate-Requests sent unanswered before the layer finishes, from
    /// the next Close on: [`MAX_TERMINATE`], or one for a renewal that
    /// does not wait for a concentrator that is gone.
    pub fn set_most_terminate(&mut self, most: u8) {
        self.most_terminate = most.max(1);
    }

    /// The most the peer receives, as LCP agreed it: a Code-Reject quotes
    /// no more than fits it (RFC 1661 section 5.6). Until then, 1492: what
    /// a PPPoE link carries.
    pub fn set_peer_mru(&mut self, mru: u16) {
        self.peer_mru = mru;
    }

    /// Its state.
    pub fn state(&self) -> State {
        self.state
    }

    /// Its options.
    pub fn options(&self) -> &O {
        &self.options
    }

    /// Its options, to change between requests.
    pub fn options_mut(&mut self) -> &mut O {
        &mut self.options
    }

    /// Why it was last given up, until it is up again.
    pub fn given_up(&self) -> Option<GivenUp> {
        self.given_up
    }

    /// The identifier of a packet of ours that is no reply: the next one.
    pub fn identifier(&mut self) -> u8 {
        let identifier = self.identifier;
        self.identifier = self.identifier.wrapping_add(1);
        identifier
    }

    /// The peer sent a packet of the protocol this automaton does not see
    /// -- LCP's Echo, Discard, Identification or Time-Remaining outside
    /// Opened: it listens, so no request of ours goes early.
    pub fn heard(&mut self) {
        self.expired = false;
    }

    /// What `event` -- Up, Down, Open, Close -- does.
    pub fn event(&mut self, event: Event) -> Vec<Output> {
        self.run(event, None, None)
    }

    /// The Restart timer expired.
    pub fn expired(&mut self) -> Vec<Output> {
        let event = if self.restart > 0 {
            Event::TimeoutWithCount
        } else {
            Event::TimeoutExhausted
        };
        if event == Event::TimeoutExhausted && self.negotiating() {
            self.given_up = Some(GivenUp::Unanswered);
        }
        if event == Event::TimeoutWithCount {
            self.period = self.period.saturating_mul(2).min(RESTART);
            // Our request unanswered in Req-Sent: the peer may not listen
            // yet. In Ack-Received or Ack-Sent it has spoken already.
            self.expired = self.state == State::RequestSent;
        }
        self.run(event, None, None)
    }

    /// What the control packet `packet` of this protocol does; `own` says
    /// whether its code is one the protocol has beyond the automaton's
    /// (LCP's Protocol-Reject, Echo, Discard, Identification and
    /// Time-Remaining), which the layer around it handles, and which is no
    /// unknown code.
    pub fn receive(&mut self, packet: control::Packet<'_>, own: bool) -> Vec<Output> {
        let received = Some(packet.identifier);
        // The peer's first request after a request of ours went
        // unanswered in Req-Sent: that request is sent again at once. Any
        // packet of the peer's says it listens, and ends the chance.
        let early = packet.code == code::CONFIGURE_REQUEST
            && self.state == State::RequestSent
            && self.expired
            && self.restart > 0;
        self.expired = false;
        match packet.code {
            code::CONFIGURE_REQUEST => {
                let Ok(requested) = options::read(packet.data) else {
                    return Vec::new();
                };
                // Closed, Closing and Stopping answer a request alike,
                // whatever it asks: it is not judged there.
                if matches!(self.state, State::Closed | State::Closing | State::Stopping) {
                    return self.run(Event::GoodRequest, received, None);
                }
                // Initial and Starting do nothing with it: not judged.
                if matches!(self.state, State::Initial | State::Starting) {
                    return Vec::new();
                }
                // A request in Opened begins a new negotiation (This-Layer-
                // Down): judged afresh.
                if self.state == State::Opened {
                    self.options.renegotiated();
                }
                let refusing = self.naks >= MAX_FAILURE;
                let reply = |code: Code, data: &[u8]| control::write(code, packet.identifier, data);
                let mut outputs = match self.options.judge(&requested, refusing) {
                    Verdict::Ack => {
                        let ack = reply(code::CONFIGURE_ACK, packet.data);
                        self.run(Event::GoodRequest, received, Some(&ack))
                    }
                    Verdict::Nak(suggested) => {
                        let nak = reply(code::CONFIGURE_NAK, &suggested);
                        self.naks = self.naks.saturating_add(1);
                        self.run(Event::BadRequest, received, Some(&nak))
                    }
                    Verdict::Reject(refused) => {
                        let reject = reply(code::CONFIGURE_REJECT, &refused);
                        self.run(Event::BadRequest, received, Some(&reject))
                    }
                };
                if early && self.negotiating() {
                    outputs.extend(self.run(Event::TimeoutWithCount, None, None));
                }
                outputs
            }
            code::CONFIGURE_ACK if self.negotiating() => {
                // Our last request, as it was: its options are agreed.
                let ours = self.request.take_if(|(identifier, ours)| {
                    *identifier == packet.identifier && ours.as_slice() == packet.data
                });
                if ours.is_none() {
                    return Vec::new();
                }
                self.run(Event::Ack, received, None)
            }
            code::CONFIGURE_NAK | code::CONFIGURE_REJECT if self.negotiating() => {
                self.refused(packet)
            }
            // In Opened our last request was answered already: another
            // answer is a duplicate or stale, and the identifier no longer
            // that of a request awaiting one (RFC 1661 sections 5.2 to 5.4
            // discard it; pppd does). Taking it as the table's RCA or RCN
            // would tear an open layer down for a stray packet.
            code::CONFIGURE_ACK | code::CONFIGURE_NAK | code::CONFIGURE_REJECT
                if self.state == State::Opened =>
            {
                Vec::new()
            }
            code::CONFIGURE_ACK | code::CONFIGURE_NAK | code::CONFIGURE_REJECT => {
                self.run(Event::Ack, received, None)
            }
            code::TERMINATE_REQUEST => self.run(Event::TerminateRequest, received, None),
            code::TERMINATE_ACK => self.run(Event::TerminateAck, received, None),
            code::CODE_REJECT => {
                // What cannot be done without is the automaton's own codes,
                // Configure-Request to Code-Reject.
                let catastrophic = packet.data.first().is_none_or(|rejected| {
                    (code::CONFIGURE_REQUEST.byte()..=code::CODE_REJECT.byte()).contains(rejected)
                });
                self.reject(catastrophic)
            }
            _ if own => Vec::new(),
            _ => {
                let mut rejected = control::write(packet.code, packet.identifier, packet.data);
                rejected.truncate(usize::from(self.peer_mru).saturating_sub(4));
                let identifier = self.identifier();
                let reject = control::write(code::CODE_REJECT, identifier, &rejected);
                self.run(Event::UnknownCode, received, Some(&reject))
            }
        }
    }

    /// An Echo-Request, Echo-Reply or Discard-Request arrived: RXR.
    pub fn echo(&mut self) -> Vec<Output> {
        self.run(Event::Echo, None, None)
    }

    /// The protocol was rejected, by a Code-Reject or the peer's LCP's
    /// Protocol-Reject: RXJ+, or RXJ- where it is `catastrophic`.
    pub fn reject(&mut self, catastrophic: bool) -> Vec<Output> {
        if !catastrophic {
            return self.run(Event::PermittedReject, None, None);
        }
        if self.negotiating() || self.state == State::Opened {
            self.given_up = Some(GivenUp::Rejected);
        }
        self.run(Event::CatastrophicReject, None, None)
    }

    /// Whether it is negotiating: in Request-Sent, Ack-Received or
    /// Ack-Sent.
    fn negotiating(&self) -> bool {
        matches!(
            self.state,
            State::RequestSent | State::AckReceived | State::AckSent
        )
    }

    /// A Configure-Nak or -Reject: the answer to our last request alone,
    /// and a Reject only of options it asked for, as they were (RFC 1661
    /// section 5.4).
    fn refused(&mut self, packet: control::Packet<'_>) -> Vec<Output> {
        let Some((_, ours)) = self
            .request
            .as_ref()
            .filter(|(identifier, _)| *identifier == packet.identifier)
        else {
            return Vec::new();
        };
        let (Ok(answered), Ok(asked)) = (options::read(packet.data), options::read(ours)) else {
            return Vec::new();
        };
        if packet.code == code::CONFIGURE_REJECT {
            if !answered.iter().all(|option| asked.contains(option)) {
                return Vec::new();
            }
            self.options.rejected(&answered);
        } else {
            self.options.naked(&answered);
        }
        self.request = None;
        self.run(Event::Nak, Some(packet.identifier), None)
    }

    /// `event` run through the table, its actions done: `received` is the
    /// identifier of the packet that made it, which an sta answers with,
    /// and `reply` the packet an sca, scn or scj sends.
    fn run(&mut self, event: Event, received: Option<u8>, reply: Option<&[u8]>) -> Vec<Output> {
        // An exchange more than a negotiation may take is the Restart
        // timer's last expiry.
        let exchanging = matches!(event, Event::BadRequest | Event::Nak);
        let event = if exchanging && self.negotiating() && self.exchanges >= MOST_EXCHANGES {
            self.given_up = Some(GivenUp::Unconverged);
            Event::TimeoutExhausted
        } else {
            event
        };
        let Some((acts, next)) = transition(self.state, event) else {
            return Vec::new();
        };
        // Opened left otherwise than by a request, which forgot it before
        // it was judged.
        if self.state == State::Opened
            && next != State::Opened
            && !matches!(event, Event::GoodRequest | Event::BadRequest)
        {
            self.options.renegotiated();
        }
        let terminating = acts.contains(&Act::SendTerminateRequest);
        let mut outputs = Vec::new();
        for act in acts {
            match act {
                Act::ThisLayerUp => {
                    self.exchanges = 0;
                    self.given_up = None;
                    outputs.push(Output::Up);
                }
                Act::ThisLayerDown => outputs.push(Output::Down),
                Act::ThisLayerStarted => outputs.push(Output::Started),
                Act::ThisLayerFinished => outputs.push(Output::Finished),
                Act::InitialiseRestartCount => {
                    self.restart = if terminating {
                        self.most_terminate
                    } else {
                        MAX_CONFIGURE
                    };
                    self.period = self.initial;
                    self.expired = false;
                }
                Act::ZeroRestartCount => {
                    self.restart = 0;
                    outputs.push(Output::Arm(self.period));
                }
                Act::SendConfigureRequest => {
                    let data = self.options.request();
                    let identifier = self.identifier();
                    let packet = control::write(code::CONFIGURE_REQUEST, identifier, &data);
                    outputs.push(Output::Send(packet));
                    self.request = Some((identifier, data));
                    self.restart = self.restart.saturating_sub(1);
                    self.exchanges = self.exchanges.saturating_add(1);
                    outputs.push(Output::Arm(self.period));
                }
                Act::SendConfigureAck => {
                    self.naks = 0;
                    outputs.extend(reply.map(|reply| Output::Send(reply.to_vec())));
                }
                Act::SendConfigureNak => {
                    self.exchanges = self.exchanges.saturating_add(1);
                    outputs.extend(reply.map(|reply| Output::Send(reply.to_vec())));
                }
                Act::SendCodeReject => {
                    outputs.extend(reply.map(|reply| Output::Send(reply.to_vec())));
                }
                Act::SendTerminateRequest => {
                    let identifier = self.identifier();
                    let packet = control::write(code::TERMINATE_REQUEST, identifier, b"");
                    outputs.push(Output::Send(packet));
                    self.restart = self.restart.saturating_sub(1);
                    outputs.push(Output::Arm(self.period));
                }
                Act::SendTerminateAck => outputs.extend(received.map(|identifier| {
                    Output::Send(control::write(code::TERMINATE_ACK, identifier, b""))
                })),
                Act::SendEchoReply => outputs.push(Output::EchoReply),
            }
        }
        if !timed(next) {
            outputs.retain(|output| !matches!(output, Output::Arm(_)));
            if timed(self.state) {
                outputs.push(Output::Disarm);
            }
        }
        if !matches!(
            next,
            State::RequestSent | State::AckReceived | State::AckSent
        ) {
            self.request = None;
        }
        self.state = next;
        outputs
    }
}

/// Whether `state` runs the Restart timer: a request of ours waits for its
/// answer there.
fn timed(state: State) -> bool {
    matches!(
        state,
        State::Closing | State::Stopping | State::RequestSent | State::AckReceived | State::AckSent
    )
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::time::Duration;

    use proptest::collection::vec;
    use proptest::sample::select;

    use super::{
        Act, Event, GivenUp, MAX_CONFIGURE, MAX_FAILURE, MAX_TERMINATE, MOST_EXCHANGES, Negotiator,
        Options, Output, RESTART, State, Verdict, transition,
    };
    use crate::ppp::control::{self, Code, code};
    use crate::ppp::options::{self, ConfigurationOption};

    /// RFC 1661 section 4.1's state transition table, as the RFC prints
    /// it -- its two halves, one row an event -- with the restart,
    /// passive and crossed-connection options ("r", "p", "x") taken off,
    /// which the automaton does not implement (section 4.1 makes them
    /// options).
    const RFC_1661: &str = "
      | State
      |    0         1         2         3         4         5
Events| Initial   Starting  Closed    Stopped   Closing   Stopping
------+-----------------------------------------------------------
 Up   |    2     irc,scr/6     -         -         -         -
 Down |    -         -         0       tls/1       0         1
 Open |  tls/1       1     irc,scr/6     3r        5r        5r
 Close|    0       tlf/0       2         2         4         4
  TO+ |    -         -         -         -       str/4     str/5
  TO- |    -         -         -         -       tlf/2     tlf/3
 RCR+ |    -         -       sta/2 irc,scr,sca/8   4         5
 RCR- |    -         -       sta/2 irc,scr,scn/6   4         5
 RCA  |    -         -       sta/2     sta/3       4         5
 RCN  |    -         -       sta/2     sta/3       4         5
 RTR  |    -         -       sta/2     sta/3     sta/4     sta/5
 RTA  |    -         -         2         3       tlf/2     tlf/3
 RUC  |    -         -       scj/2     scj/3     scj/4     scj/5
 RXJ+ |    -         -         2         3         4         5
 RXJ- |    -         -       tlf/2     tlf/3     tlf/2     tlf/3
 RXR  |    -         -         2         3         4         5

      | State
      |    6         7         8           9
Events| Req-Sent  Ack-Rcvd  Ack-Sent    Opened
------+-----------------------------------------
 Up   |    -         -         -           -
 Down |    1         1         1         tld/1
 Open |    6         7         8           9r
 Close|irc,str/4 irc,str/4 irc,str/4 tld,irc,str/4
  TO+ |  scr/6     scr/6     scr/8         -
  TO- |  tlf/3p    tlf/3p    tlf/3p        -
 RCR+ |  sca/8   sca,tlu/9   sca/8   tld,scr,sca/8
 RCR- |  scn/6     scn/7     scn/6   tld,scr,scn/6
 RCA  |  irc/7     scr/6x    irc,tlu/9   tld,scr/6x
 RCN  |irc,scr/6   scr/6x  irc,scr/8   tld,scr/6x
 RTR  |  sta/6     sta/6     sta/6     tld,zrc,sta/5
 RTA  |    6         6         8       tld,scr/6
 RUC  |  scj/6     scj/7     scj/8       scj/9
 RXJ+ |    6         6         8           9
 RXJ- |  tlf/3     tlf/3     tlf/3   tld,irc,str/5
 RXR  |    6         7         8         ser/9
";

    const STATES: [State; 10] = [
        State::Initial,
        State::Starting,
        State::Closed,
        State::Stopped,
        State::Closing,
        State::Stopping,
        State::RequestSent,
        State::AckReceived,
        State::AckSent,
        State::Opened,
    ];

    const EVENTS: [(&str, Event); 16] = [
        ("Up", Event::Up),
        ("Down", Event::Down),
        ("Open", Event::Open),
        ("Close", Event::Close),
        ("TO+", Event::TimeoutWithCount),
        ("TO-", Event::TimeoutExhausted),
        ("RCR+", Event::GoodRequest),
        ("RCR-", Event::BadRequest),
        ("RCA", Event::Ack),
        ("RCN", Event::Nak),
        ("RTR", Event::TerminateRequest),
        ("RTA", Event::TerminateAck),
        ("RUC", Event::UnknownCode),
        ("RXJ+", Event::PermittedReject),
        ("RXJ-", Event::CatastrophicReject),
        ("RXR", Event::Echo),
    ];

    /// An action as the RFC abbreviates it.
    fn act(word: &str) -> Act {
        match word {
            "tlu" => Act::ThisLayerUp,
            "tld" => Act::ThisLayerDown,
            "tls" => Act::ThisLayerStarted,
            "tlf" => Act::ThisLayerFinished,
            "irc" => Act::InitialiseRestartCount,
            "zrc" => Act::ZeroRestartCount,
            "scr" => Act::SendConfigureRequest,
            "sca" => Act::SendConfigureAck,
            "scn" => Act::SendConfigureNak,
            "str" => Act::SendTerminateRequest,
            "sta" => Act::SendTerminateAck,
            "scj" => Act::SendCodeReject,
            _ => Act::SendEchoReply,
        }
    }

    /// A cell of the table: its event, its state, and the actions and the
    /// state after them, where it is not empty.
    type Cell = (Event, State, Option<(Vec<Act>, State)>);

    /// The table read: each event's cells, state by state.
    fn table() -> Vec<Cell> {
        let mut cells = Vec::new();
        for (half, first) in RFC_1661.split("\n\n").zip([0_usize, 6]) {
            for line in half
                .lines()
                .skip_while(|line| !line.starts_with("------"))
                .skip(1)
            {
                let (name, row) = line.split_once('|').expect("an event's row");
                let event = EVENTS
                    .iter()
                    .find(|(word, _)| *word == name.trim())
                    .map(|(_, event)| *event)
                    .expect("an event of the table");
                for (offset, cell) in row.split_whitespace().enumerate() {
                    let state = STATES[first + offset];
                    let cell = cell.trim_end_matches(['r', 'p', 'x']);
                    let entry = (cell != "-").then(|| {
                        let (acts, next) = cell.rsplit_once('/').unwrap_or(("", cell));
                        let acts = acts.split(',').filter(|word| !word.is_empty()).map(act);
                        let next: usize = next.parse().expect("a state's number");
                        (acts.collect(), STATES[next])
                    });
                    cells.push((event, state, entry));
                }
            }
        }
        cells
    }

    #[test]
    fn every_cell_of_rfc_1661_s_table_is_the_automaton_s_transition() {
        let cells = table();
        assert_eq!(cells.len(), 16 * 10, "every event in every state");
        for (event, state, expected) in cells {
            let found = transition(state, event).map(|(acts, next)| (acts.to_vec(), next));
            assert_eq!(found, expected, "{event:?} in {state:?}");
        }
    }

    /// Options that agree to everything, or Nak or Reject everything the
    /// peer asks for, as the test says; ours one option, whose value counts
    /// the requests made.
    #[derive(Debug, Default)]
    struct Scripted {
        verdict: u8,
        requests: u8,
        naked: u8,
        rejected: u8,
    }

    impl Options for Scripted {
        fn request(&mut self) -> Vec<u8> {
            self.requests += 1;
            options::write(1, options::Value::fixed(&[self.requests]))
        }

        fn judge(&mut self, requested: &[ConfigurationOption<'_>], refusing: bool) -> Verdict {
            let all = options::write_all(requested);
            match self.verdict {
                0 => Verdict::Ack,
                1 if !refusing => Verdict::Nak(all),
                _ => Verdict::Reject(all),
            }
        }

        fn naked(&mut self, _suggested: &[ConfigurationOption<'_>]) {
            self.naked += 1;
        }

        fn rejected(&mut self, _refused: &[ConfigurationOption<'_>]) {
            self.rejected += 1;
        }
    }

    /// The control packets among `outputs`, read.
    fn sent(outputs: &[Output]) -> Vec<(Code, u8, Vec<u8>)> {
        outputs
            .iter()
            .filter_map(|output| match output {
                Output::Send(packet) => {
                    let packet = control::read(packet).expect("a control packet");
                    Some((packet.code, packet.identifier, packet.data.to_vec()))
                }
                _ => None,
            })
            .collect()
    }

    /// A negotiator brought to Request-Sent, and its first request.
    fn requesting(verdict: u8) -> (Negotiator<Scripted>, (Code, u8, Vec<u8>)) {
        let mut negotiator = Negotiator::new(Scripted {
            verdict,
            ..Scripted::default()
        });
        assert_eq!(negotiator.event(Event::Open), [Output::Started]);
        let outputs = negotiator.event(Event::Up);
        assert_eq!(negotiator.state(), State::RequestSent);
        assert!(outputs.contains(&Output::Arm(RESTART)));
        let request = sent(&outputs).remove(0);
        (negotiator, request)
    }

    fn packet(code: Code, identifier: u8, data: &[u8]) -> Vec<u8> {
        control::write(code, identifier, data)
    }

    fn receive<O: Options>(negotiator: &mut Negotiator<O>, bytes: &[u8]) -> Vec<Output> {
        negotiator.receive(control::read(bytes).expect("a packet"), false)
    }

    #[test]
    fn a_request_acknowledged_both_ways_opens_the_layer_and_stops_the_timer() {
        let (mut negotiator, (code, identifier, data)) = requesting(0);
        assert_eq!(code, code::CONFIGURE_REQUEST);
        // An Ack of another identifier, or of other options, is no Ack.
        assert_eq!(
            receive(
                &mut negotiator,
                &packet(code::CONFIGURE_ACK, identifier + 1, &data)
            ),
            []
        );
        assert_eq!(
            receive(
                &mut negotiator,
                &packet(code::CONFIGURE_ACK, identifier, b"")
            ),
            []
        );
        assert_eq!(
            receive(
                &mut negotiator,
                &packet(code::CONFIGURE_ACK, identifier, &data)
            ),
            []
        );
        assert_eq!(negotiator.state(), State::AckReceived);
        // The peer's request, acknowledged as it came: the layer is up.
        let theirs = options::write(9, options::Value::fixed(b"v"));
        let outputs = receive(
            &mut negotiator,
            &packet(code::CONFIGURE_REQUEST, 40, &theirs),
        );
        assert_eq!(sent(&outputs), [(code::CONFIGURE_ACK, 40, theirs)]);
        assert!(outputs.contains(&Output::Up) && outputs.contains(&Output::Disarm));
        assert_eq!(negotiator.state(), State::Opened);
        assert_eq!(negotiator.given_up(), None);
        // A request in Opened takes the layer down and negotiates again.
        let outputs = receive(&mut negotiator, &packet(code::CONFIGURE_REQUEST, 41, b""));
        assert_eq!(outputs[0], Output::Down);
        assert_eq!(negotiator.state(), State::AckSent);
    }

    #[test]
    fn a_silent_peer_is_sent_max_configure_requests_and_given_up() {
        let (mut negotiator, _) = requesting(0);
        let mut requests = 1;
        while negotiator.state() == State::RequestSent {
            let outputs = negotiator.expired();
            requests += sent(&outputs).len();
        }
        assert_eq!(requests, usize::from(MAX_CONFIGURE));
        assert_eq!(negotiator.state(), State::Stopped);
        assert_eq!(negotiator.given_up(), Some(GivenUp::Unanswered));
        // Stopped knows no timer.
        assert_eq!(negotiator.expired(), []);
    }

    #[test]
    fn naks_turn_to_rejects_after_max_failure_and_a_reject_must_be_of_what_was_asked() {
        let (mut negotiator, (_, identifier, data)) = requesting(1);
        let theirs = options::write(9, options::Value::fixed(b"v"));
        for round in 0..=MAX_FAILURE {
            let outputs = receive(
                &mut negotiator,
                &packet(code::CONFIGURE_REQUEST, round, &theirs),
            );
            let expected = if round < MAX_FAILURE {
                code::CONFIGURE_NAK
            } else {
                code::CONFIGURE_REJECT
            };
            assert_eq!(sent(&outputs)[0].0, expected, "round {round}");
        }
        // A Reject of an option we did not ask for is discarded.
        let other = options::write(2, options::Value::fixed(b"x"));
        assert_eq!(
            receive(
                &mut negotiator,
                &packet(code::CONFIGURE_REJECT, identifier, &other)
            ),
            []
        );
        // A Reject of ours, and a Nak, each make the next request.
        let outputs = receive(
            &mut negotiator,
            &packet(code::CONFIGURE_REJECT, identifier, &data),
        );
        let (_, next, again) = sent(&outputs).remove(0);
        assert_eq!(negotiator.options().rejected, 1);
        let outputs = receive(&mut negotiator, &packet(code::CONFIGURE_NAK, next, &again));
        assert_eq!(sent(&outputs).len(), 1);
        assert_eq!(negotiator.options().naked, 1);
        // An answer to an old request, or that cannot be read, is none.
        assert_eq!(
            receive(&mut negotiator, &packet(code::CONFIGURE_NAK, next, &again)),
            []
        );
        assert_eq!(
            receive(&mut negotiator, &packet(code::CONFIGURE_REQUEST, 9, &[1])),
            []
        );
    }

    #[test]
    fn a_peer_that_never_agrees_is_given_up_after_the_most_exchanges() {
        let (mut negotiator, (_, mut identifier, mut data)) = requesting(0);
        let mut exchanges = 1;
        while negotiator.state() == State::RequestSent {
            let outputs = receive(
                &mut negotiator,
                &packet(code::CONFIGURE_NAK, identifier, &data),
            );
            if let Some((_, next, again)) = sent(&outputs).into_iter().next() {
                (identifier, data) = (next, again);
                exchanges += 1;
            }
        }
        assert_eq!(exchanges, usize::from(MOST_EXCHANGES));
        assert_eq!(negotiator.state(), State::Stopped);
        assert_eq!(negotiator.given_up(), Some(GivenUp::Unconverged));
    }

    #[test]
    fn terminate_unknown_codes_and_rejects_follow_the_table() {
        let (mut negotiator, _) = requesting(0);
        // An unknown code is Code-Rejected, quoting it; a code of the
        // layer's own is left to it.
        let outputs = receive(&mut negotiator, &packet(Code::new(99), 7, b"what"));
        let (code, _, quoted) = sent(&outputs).remove(0);
        assert_eq!(code, code::CODE_REJECT);
        assert_eq!(quoted, packet(Code::new(99), 7, b"what"));
        assert_eq!(
            negotiator.receive(
                control::read(&packet(code::ECHO_REQUEST, 1, b"")).expect("read"),
                true
            ),
            []
        );
        // A Code-Reject of an echo is permitted; of a request, catastrophic.
        assert_eq!(
            receive(
                &mut negotiator,
                &packet(code::CODE_REJECT, 1, &[code::ECHO_REQUEST.byte()])
            ),
            []
        );
        assert_eq!(negotiator.state(), State::RequestSent);
        let outputs = receive(
            &mut negotiator,
            &packet(code::CODE_REJECT, 2, &[code::CONFIGURE_REQUEST.byte()]),
        );
        assert!(outputs.contains(&Output::Finished));
        assert_eq!(negotiator.given_up(), Some(GivenUp::Rejected));
        // In Stopped, a request opens it again; a Terminate-Request is
        // acknowledged with its identifier.
        let outputs = receive(&mut negotiator, &packet(code::TERMINATE_REQUEST, 33, b""));
        assert_eq!(sent(&outputs), [(code::TERMINATE_ACK, 33, Vec::new())]);
        let outputs = receive(&mut negotiator, &packet(code::CONFIGURE_REQUEST, 34, b""));
        assert_eq!(negotiator.state(), State::AckSent);
        assert_eq!(sent(&outputs).len(), 2);
        // Closed: Terminate-Requests twice, then finished.
        let outputs = negotiator.event(Event::Close);
        assert_eq!(sent(&outputs)[0].0, code::TERMINATE_REQUEST);
        let mut terminates = 1;
        while negotiator.state() == State::Closing {
            let outputs = negotiator.expired();
            terminates += sent(&outputs).len();
            if outputs.contains(&Output::Finished) {
                assert!(outputs.contains(&Output::Disarm));
            }
        }
        assert_eq!(terminates, usize::from(MAX_TERMINATE));
        assert_eq!(negotiator.state(), State::Closed);
        // Closed answers whatever comes with a Terminate-Ack, unjudged.
        let outputs = receive(&mut negotiator, &packet(code::CONFIGURE_REQUEST, 50, b""));
        assert_eq!(sent(&outputs), [(code::TERMINATE_ACK, 50, Vec::new())]);
        assert_eq!(
            receive(&mut negotiator, &packet(code::CONFIGURE_ACK, 51, b"")).len(),
            1
        );
        assert_eq!(negotiator.echo(), []);
        assert_eq!(negotiator.reject(false), []);
    }

    /// Where two automata over a lossy link came to.
    struct Outcome {
        states: [State; 2],
        /// When the last timer fired, the link's packets taking no time.
        elapsed: Duration,
    }

    /// Two automata, their Restart timers beginning at `initial`, over a
    /// link that loses each packet `lost` says in turn and no more after
    /// it: packets delivered while any is in flight, the earliest timer
    /// fired while none is, until neither has anything to do.
    fn over_loss(initial: Duration, lost: &[bool]) -> Outcome {
        let mut sides = [
            Negotiator::new(Scripted::default()),
            Negotiator::new(Scripted::default()),
        ];
        let mut flight: [VecDeque<Vec<u8>>; 2] = [VecDeque::new(), VecDeque::new()];
        // Each side's timer: when it expires.
        let mut armed: [Option<Duration>; 2] = [None, None];
        let mut lost = lost.iter().copied().chain(std::iter::repeat(false));
        let mut now = Duration::ZERO;
        let take = |side: usize,
                    outputs: Vec<Output>,
                    now: Duration,
                    flight: &mut [VecDeque<Vec<u8>>; 2],
                    armed: &mut [Option<Duration>; 2]| {
            for output in outputs {
                match output {
                    Output::Send(packet) => flight[1 - side].push_back(packet),
                    Output::Arm(period) => armed[side] = Some(now + period),
                    Output::Disarm => armed[side] = None,
                    _ => {}
                }
            }
        };
        for (side, negotiator) in sides.iter_mut().enumerate() {
            negotiator.set_initial(initial);
            let mut outputs = negotiator.event(Event::Open);
            outputs.extend(negotiator.event(Event::Up));
            take(side, outputs, now, &mut flight, &mut armed);
        }
        for _ in 0..2000 {
            if let Some(side) = (0..2).find(|side| !flight[*side].is_empty()) {
                let packet = flight[side].pop_front().expect("in flight");
                if lost.next().expect("endless") {
                    continue;
                }
                let read = control::read(&packet).expect("a packet of ours");
                let outputs = sides[side].receive(read, false);
                take(side, outputs, now, &mut flight, &mut armed);
                continue;
            }
            let Some(side) = (0..2)
                .filter(|side| armed[*side].is_some())
                .min_by_key(|side| armed[*side])
            else {
                break;
            };
            now = armed[side].take().expect("armed");
            let outputs = sides[side].expired();
            take(side, outputs, now, &mut flight, &mut armed);
        }
        Outcome {
            states: [sides[0].state(), sides[1].state()],
            elapsed: now,
        }
    }

    #[test]
    fn one_lost_request_costs_the_restart_timers_first_period_not_three_seconds() {
        // The lab's case: the first Configure-Request lost while the
        // concentrator was attaching.
        let lost = [true];
        let fixed = over_loss(RESTART, &lost);
        let adaptive = over_loss(Duration::from_millis(200), &lost);
        assert_eq!(fixed.states, [State::Opened; 2]);
        assert_eq!(adaptive.states, [State::Opened; 2]);
        assert_eq!(fixed.elapsed, RESTART);
        assert_eq!(adaptive.elapsed, Duration::from_millis(200));
        assert_eq!(over_loss(RESTART, &[]).elapsed, Duration::ZERO);
    }

    #[test]
    fn the_peer_s_first_request_after_an_expiry_brings_our_request_again_at_once() {
        let request = || {
            packet(
                code::CONFIGURE_REQUEST,
                7,
                &options::write(9, options::Value::fixed(b"v")),
            )
        };
        let mut ours = Negotiator::new(Scripted::default());
        ours.set_initial(Duration::from_millis(200));
        ours.event(Event::Open);
        // Request 1 lost: the peer did not listen yet.
        assert_eq!(sent(&ours.event(Event::Up))[0].1, 1);
        // The peer's request before any expiry: answered alone.
        let mut fresh = Negotiator::new(Scripted::default());
        fresh.event(Event::Open);
        fresh.event(Event::Up);
        let answered = sent(&receive(&mut fresh, &request()));
        assert_eq!(
            answered,
            [(
                code::CONFIGURE_ACK,
                7,
                options::write(9, options::Value::fixed(b"v"))
            )]
        );
        // Request 2 lost too, the timer doubled.
        let again = ours.expired();
        assert!(again.contains(&Output::Arm(Duration::from_millis(400))));
        // The peer's request: acknowledged, and request 3 sent with it, the
        // timer kept at its period.
        let outputs = receive(&mut ours, &request());
        let codes: Vec<(Code, u8)> = sent(&outputs)
            .iter()
            .map(|(code, id, _)| (*code, *id))
            .collect();
        assert_eq!(
            codes,
            [(code::CONFIGURE_ACK, 7), (code::CONFIGURE_REQUEST, 3)]
        );
        assert!(outputs.contains(&Output::Arm(Duration::from_millis(400))));
        assert_eq!(ours.state(), State::AckSent);
        // Once: the peer's request again is answered alone.
        let codes: Vec<Code> = sent(&receive(&mut ours, &request()))
            .iter()
            .map(|(code, ..)| *code)
            .collect();
        assert_eq!(codes, [code::CONFIGURE_ACK]);
        // The Ack of request 3 opens the layer; one of request 2 would not.
        assert_eq!(
            receive(
                &mut ours,
                &packet(
                    code::CONFIGURE_ACK,
                    2,
                    &options::write(1, options::Value::fixed(&[2]))
                )
            ),
            []
        );
        let opened = receive(
            &mut ours,
            &packet(
                code::CONFIGURE_ACK,
                3,
                &options::write(1, options::Value::fixed(&[3])),
            ),
        );
        assert!(opened.contains(&Output::Up));
        // With the counter spent, nothing is sent early.
        let mut spent = Negotiator::new(Scripted::default());
        spent.event(Event::Open);
        spent.event(Event::Up);
        for _ in 1..MAX_CONFIGURE {
            spent.expired();
        }
        let codes: Vec<Code> = sent(&receive(&mut spent, &request()))
            .iter()
            .map(|(code, ..)| *code)
            .collect();
        assert_eq!(codes, [code::CONFIGURE_ACK]);
    }

    #[test]
    fn a_peer_that_spoke_since_the_expiry_or_answered_before_it_brings_nothing_early() {
        let request = || {
            packet(
                code::CONFIGURE_REQUEST,
                7,
                &options::write(9, options::Value::fixed(b"v")),
            )
        };
        let codes = |outputs: &[Output]| -> Vec<Code> {
            sent(outputs).iter().map(|(code, ..)| *code).collect()
        };
        // Its Terminate-Request after our expiry: it listens, so its
        // request is answered alone.
        let mut ours = Negotiator::new(Scripted::default());
        ours.event(Event::Open);
        ours.event(Event::Up);
        ours.expired();
        let terminated = receive(&mut ours, &packet(code::TERMINATE_REQUEST, 3, b""));
        assert_eq!(codes(&terminated), [code::TERMINATE_ACK]);
        assert_eq!(
            codes(&receive(&mut ours, &request())),
            [code::CONFIGURE_ACK]
        );
        // An expiry in Ack-Received: the peer had answered our request.
        let mut ours = Negotiator::new(Scripted::default());
        ours.event(Event::Open);
        let first = sent(&ours.event(Event::Up));
        let (_, identifier, data) = &first[0];
        receive(&mut ours, &packet(code::CONFIGURE_ACK, *identifier, data));
        assert_eq!(ours.state(), State::AckReceived);
        assert_eq!(codes(&ours.expired()), [code::CONFIGURE_REQUEST]);
        assert_eq!(
            codes(&receive(&mut ours, &request())),
            [code::CONFIGURE_ACK]
        );
    }

    #[test]
    fn one_terminate_request_a_word_heard_and_a_malformed_refusal_each_do_what_they_say() {
        let codes = |outputs: &[Output]| -> Vec<Code> {
            sent(outputs).iter().map(|(code, ..)| *code).collect()
        };
        let opened = || {
            let mut negotiator = Negotiator::new(Scripted::default());
            negotiator.event(Event::Open);
            let (_, identifier, data) = sent(&negotiator.event(Event::Up)).remove(0);
            receive(
                &mut negotiator,
                &packet(code::CONFIGURE_ACK, identifier, &data),
            );
            receive(
                &mut negotiator,
                &packet(
                    code::CONFIGURE_REQUEST,
                    9,
                    &options::write(1, options::Value::fixed(&[1])),
                ),
            );
            assert_eq!(negotiator.state(), State::Opened);
            negotiator
        };
        // Max-Terminate one: a single Terminate-Request, and the layer
        // finished at the timer's first expiry.
        let mut negotiator = opened();
        negotiator.set_most_terminate(0);
        assert_eq!(
            codes(&negotiator.event(Event::Close)),
            [code::TERMINATE_REQUEST]
        );
        let expiry = negotiator.expired();
        assert_eq!(codes(&expiry), Vec::<Code>::new());
        assert!(expiry.contains(&Output::Finished));
        assert_eq!(negotiator.state(), State::Closed);
        // The options changed between requests: the next request is theirs.
        let mut negotiator = opened();
        negotiator.options_mut().requests = 40;
        receive(
            &mut negotiator,
            &packet(
                code::CONFIGURE_REQUEST,
                10,
                &options::write(1, options::Value::fixed(&[1])),
            ),
        );
        assert_eq!(negotiator.options().requests, 41, "asked again, from 40");
        // A word of the peer's after an expiry in Req-Sent: nothing early.
        let mut negotiator = Negotiator::new(Scripted::default());
        negotiator.event(Event::Open);
        negotiator.event(Event::Up);
        negotiator.expired();
        negotiator.heard();
        let answered = receive(
            &mut negotiator,
            &packet(
                code::CONFIGURE_REQUEST,
                11,
                &options::write(1, options::Value::fixed(&[1])),
            ),
        );
        assert_eq!(codes(&answered), [code::CONFIGURE_ACK]);
        // A Nak of our request whose options do not read is none.
        let (identifier, _) = negotiator.request.clone().expect("a request");
        assert_eq!(
            receive(
                &mut negotiator,
                &packet(code::CONFIGURE_NAK, identifier, &[1])
            ),
            []
        );
        assert_eq!(negotiator.state(), State::AckSent);
    }

    #[test]
    fn a_request_before_the_layer_is_up_and_a_reject_after_it_ended_change_nothing() {
        let request = packet(
            code::CONFIGURE_REQUEST,
            5,
            &options::write(1, options::Value::fixed(&[1])),
        );
        // Initial and Starting: the table does nothing, and nothing is
        // judged.
        let mut negotiator = Negotiator::new(Scripted::default());
        assert_eq!(receive(&mut negotiator, &request), []);
        negotiator.event(Event::Open);
        assert_eq!(negotiator.state(), State::Starting);
        assert_eq!(receive(&mut negotiator, &request), []);
        assert_eq!(negotiator.state(), State::Starting);
        // A catastrophic reject in Closed gives nothing up: nothing was
        // being negotiated.
        let mut negotiator = Negotiator::new(Scripted::default());
        negotiator.event(Event::Up);
        assert_eq!(negotiator.state(), State::Closed);
        negotiator.reject(true);
        assert_eq!(negotiator.given_up(), None);
        assert_eq!(negotiator.state(), State::Closed);
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Whatever the peer and the timer do, in whatever order, the
        /// layer goes up and down in turn -- never up twice, never down
        /// when it is not up, up exactly while it is Opened -- and never
        /// sends more Configure-Requests between two initialisations of
        /// the restart counter than Max-Configure, nor Terminate-Requests
        /// than Max-Terminate. (It
        /// need not start and finish in turn: the table takes Closing down
        /// to Initial without This-Layer-Finished.)
        #[test]
        fn the_layer_goes_up_and_down_in_turn_and_the_counters_bound_what_is_sent(
            verdict in 0..3_u8,
            steps in vec(select((0..14).collect::<Vec<u8>>()), 0..200),
        ) {
            let mut negotiator = Negotiator::new(Scripted { verdict, ..Scripted::default() });
            let mut up = false;
            let (mut unanswered, mut terminates) = (0, 0);
            for step in steps {
                let request = negotiator.request.clone();
                let before = negotiator.restart;
                let outputs = match step {
                    0 => negotiator.event(Event::Up),
                    1 => negotiator.event(Event::Down),
                    2 => negotiator.event(Event::Open),
                    3 => negotiator.event(Event::Close),
                    4 | 5 => negotiator.expired(),
                    6 => receive(&mut negotiator, &packet(code::CONFIGURE_REQUEST, step, &options::write(9, options::Value::fixed(b"v")))),
                    7 => {
                        let (identifier, data) = request.clone().unwrap_or((0, Vec::new()));
                        receive(&mut negotiator, &packet(code::CONFIGURE_ACK, identifier, &data))
                    }
                    8 => {
                        let (identifier, data) = request.clone().unwrap_or((0, Vec::new()));
                        receive(&mut negotiator, &packet(code::CONFIGURE_NAK, identifier, &data))
                    }
                    9 => receive(&mut negotiator, &packet(code::TERMINATE_REQUEST, 1, b"")),
                    10 => receive(&mut negotiator, &packet(code::TERMINATE_ACK, 1, b"")),
                    11 => receive(&mut negotiator, &packet(code::CODE_REJECT, 1, &[1])),
                    12 => receive(&mut negotiator, &packet(Code::new(42), 1, b"")),
                    _ => negotiator.echo(),
                };
                for output in &outputs {
                    match output {
                        Output::Up => { proptest::prop_assert!(!up); up = true; }
                        Output::Down => { proptest::prop_assert!(up); up = false; }
                        _ => {}
                    }
                }
                proptest::prop_assert_eq!(up, negotiator.state() == State::Opened);
                let codes: Vec<Code> = sent(&outputs).iter().map(|(code, _, _)| *code).collect();
                let count = |wanted: Code| codes.iter().map(|code| usize::from(*code == wanted)).sum::<usize>();
                let (requests, terminate_requests) =
                    (count(code::CONFIGURE_REQUEST), count(code::TERMINATE_REQUEST));
                // The counter initialised (or zeroed) in the step: it holds
                // other than what the step's sends alone left of it. Only
                // then does a new count of requests begin -- so a request
                // sent past the counter, early or late, is caught.
                let initialised = usize::from(negotiator.restart)
                    != usize::from(before).saturating_sub(requests + terminate_requests);
                if initialised {
                    unanswered = requests;
                    terminates = terminate_requests;
                } else {
                    unanswered += requests;
                    terminates += terminate_requests;
                }
                proptest::prop_assert!(unanswered <= usize::from(MAX_CONFIGURE), "{unanswered}");
                proptest::prop_assert!(terminates <= usize::from(MAX_TERMINATE), "{terminates}");
            }
        }

        /// Over a link that loses packets as it will, two automata never
        /// stall halfway: each ends Opened or Stopped -- given up after
        /// its bounds -- and with three packets lost or fewer, both are
        /// Opened, within the time the timers' doubling allows.
        #[test]
        fn two_automata_over_a_lossy_link_open_or_give_up_and_few_losses_open_both(
            lost in vec(proptest::bool::weighted(0.3), 0..120),
            initial in 1..3000_u64,
        ) {
            let initial = Duration::from_millis(initial);
            let outcome = over_loss(initial, &lost);
            for state in outcome.states {
                proptest::prop_assert!(matches!(state, State::Opened | State::Stopped), "{state:?}");
            }
            if lost.iter().filter(|lost| **lost).count() <= 3 {
                proptest::prop_assert_eq!(outcome.states, [State::Opened; 2]);
                proptest::prop_assert!(outcome.elapsed <= RESTART * 4, "{:?}", outcome.elapsed);
            }
        }
    }

    /// Verifies: REQ-PPPOE-4. Technique: decision-table. Oracle: specification.
    /// A request is answered by one rule at either end: a Reject of what is
    /// refused before any Nak, what would be Naked Rejected once refusing,
    /// a Nak of the values suggested, and an Ack where nothing is left.
    /// Its inputs: every rule of the table (rejected or not, naked or not,
    /// refusing or not).
    #[test]
    fn a_request_is_rejected_before_it_is_naked_and_acknowledged_where_nothing_is_left() {
        let rejected = || vec![2, 6, 0, 0, 0, 0];
        let naked = || vec![(vec![1, 4, 5, 220], vec![1, 4, 2, 64])];
        for refusing in [false, true] {
            assert_eq!(
                Verdict::of(rejected(), naked(), refusing),
                Verdict::Reject(rejected())
            );
            assert_eq!(
                Verdict::of(rejected(), Vec::new(), refusing),
                Verdict::Reject(rejected())
            );
            assert_eq!(Verdict::of(Vec::new(), Vec::new(), refusing), Verdict::Ack);
        }
        assert_eq!(
            Verdict::of(Vec::new(), naked(), false),
            Verdict::Nak(vec![1, 4, 2, 64])
        );
        assert_eq!(
            Verdict::of(Vec::new(), naked(), true),
            Verdict::Reject(vec![1, 4, 5, 220])
        );
    }
}
