// SPDX-License-Identifier: Apache-2.0

//! Follows `statime-ntp`: `src/source.rs`; changed by atomos as the crate's
//! `ATTRIBUTION.md` says file by file.
//!
//! A source: an NTS server asked at its poll interval ([`Source`]), or
//! the hypervisor's clock read directly ([`OneWaySource`]). Neither has a
//! socket or a clock of its own: the caller sends what a source says to,
//! hands in what came back with the moments it left and arrived, and sets
//! the timers it asks for.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use atomos_cryptography::nts::Key;

use crate::algorithm::ObservableSourceTimedata;
use crate::algorithm::kalman::{
    ControllerMessage, OneWaySourceController, SourceMessage, TwoWaySourceController,
};
use crate::configuration::SourceConfiguration;
use crate::cookies::CookieStash;
use crate::identifiers::ReferenceId;
use crate::packet::{self, AssociationMode, LeapIndicator, Packet, RequestIdentifier};
use crate::system::ROOT_DISPERSION_DEVIATIONS;
use crate::time::{MonotonicInstant, PollInterval, SignedDuration, Timestamp};

/// The highest stratum a server keeping time has (RFC 5905 section 7.3).
const MAX_STRATUM: u8 = 16;

/// How long an answer to a request is waited for before it is too late.
const POLL_WINDOW: Duration = Duration::from_secs(5);

/// How many requests go unanswered at the start before the source starts
/// again from the key exchange.
const STARTUP_TRIES_THRESHOLD: usize = 3;

/// The largest request a source writes, as upstream's buffer has it: room
/// for the placeholders that ask for more cookies is measured against it.
const LARGEST_REQUEST: usize = 1024;

/// What a request needs besides its cookie and placeholders: the header,
/// the identifier, the fields' headers and the authenticator.
const REQUEST_MARGIN: usize = 300;

/// What NTS's key exchange agreed for a source: the keys of both
/// directions and the cookies to ask with.
pub struct NtsSession {
    /// The cookies.
    cookies: CookieStash,
    /// The key the requests are sealed with.
    client_to_server: Key,
    /// The key the answers are sealed with.
    server_to_client: Key,
}

impl NtsSession {
    /// The session of these keys and `cookies`.
    #[must_use]
    pub fn new(client_to_server: Key, server_to_client: Key, cookies: Vec<Vec<u8>>) -> Self {
        let mut stash = CookieStash::default();
        for cookie in cookies {
            stash.store(cookie);
        }
        Self {
            cookies: stash,
            client_to_server,
            server_to_client,
        }
    }
}

impl std::fmt::Debug for NtsSession {
    /// How many cookies it holds, and nothing of the keys.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NtsSession")
            .field("cookies", &self.cookies)
            .finish_non_exhaustive()
    }
}

/// One measurement of a source: what the four timestamps of an exchange
/// say, or one reading of a clock read directly (whose `delay` is `()`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Measurement<D: std::fmt::Debug + Copy> {
    /// The round trip.
    pub delay: D,
    /// How far the source's clock is ahead of this one.
    pub offset: SignedDuration,
    /// When, on this clock.
    pub localtime: Timestamp,
    /// When, on the monotonic clock.
    pub monotime: MonotonicInstant,
    /// The source's stratum.
    pub stratum: u8,
    /// The source's round trip to its reference.
    pub root_delay: SignedDuration,
    /// The source's uncertainty about its reference, one standard
    /// deviation: of an answer, its root dispersion -- a bound of
    /// [`ROOT_DISPERSION_DEVIATIONS`] deviations -- divided by them.
    pub root_uncertainty: SignedDuration,
    /// The leap second it announces.
    pub leap: LeapIndicator,
    /// Its clock's precision, 2^precision seconds.
    pub precision: i8,
}

impl Measurement<SignedDuration> {
    /// The measurement an answer makes (RFC 5905 section 8): sent at
    /// `send`, received at `receive` on this clock, `monotime` on the
    /// monotonic one.
    fn of(
        packet: &Packet,
        send: Timestamp,
        receive: Timestamp,
        monotime: MonotonicInstant,
    ) -> Self {
        Self {
            delay: (receive - send) - (packet.transmit_timestamp() - packet.receive_timestamp()),
            offset: ((packet.receive_timestamp() - send) + (packet.transmit_timestamp() - receive))
                / 2,
            localtime: send + (receive - send) / 2,
            monotime,
            stratum: packet.stratum(),
            root_delay: packet.root_delay(),
            root_uncertainty: SignedDuration::from_seconds(
                packet.root_dispersion().to_seconds() / ROOT_DISPERSION_DEVIATIONS,
            ),
            leap: packet.leap(),
            precision: packet.precision(),
        }
    }
}

/// Whether a source answered lately (RFC 5905 section 13): eight bits,
/// shifted at every request and the lowest set by an answer. A source with
/// none set is unreachable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Reach(u8);

impl Reach {
    /// Whether any of the last eight requests was answered.
    #[must_use]
    pub(crate) const fn is_reachable(self) -> bool {
        self.0 != 0
    }

    /// An answer came.
    const fn received_packet(&mut self) {
        self.0 |= 1;
    }

    /// A request went.
    const fn poll(&mut self) {
        self.0 <<= 1;
    }

    /// How many requests have gone since the last answer.
    #[must_use]
    pub const fn unanswered_polls(self) -> u32 {
        self.0.trailing_zeros()
    }
}

/// What a server's source is, as the system judges whether it may be
/// selected and the status record says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerSnapshot {
    /// Where it is asked.
    pub address: SocketAddr,
    /// How often.
    pub poll_interval: PollInterval,
    /// Whether it answers.
    pub reach: Reach,
    /// Its stratum.
    pub stratum: u8,
    /// Its reference.
    pub reference_id: ReferenceId,
    /// Whether its last answer named this machine as its reference: it
    /// follows this machine, and to follow it back is a timing loop (RFC
    /// 5905 section 7.3).
    pub looped: bool,
}

atomos_error::error! {
    /// Why a server's source may not be selected.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Unselectable {
        /// It has not answered lately.
        #[error("it has not answered any of its last eight requests")]
        Unreachable,
        /// Its stratum says it keeps no time.
        #[error("its stratum says it keeps no time")]
        Stratum,
        /// It follows this machine.
        #[error("it follows this machine (a timing loop)")]
        Loop,
    }
}

impl ServerSnapshot {
    /// Whether it may be selected: it answers, keeps time, and not this
    /// machine's.
    ///
    /// # Errors
    ///
    /// Why not.
    pub const fn accept_synchronisation(&self) -> Result<(), Unselectable> {
        if self.stratum >= MAX_STRATUM {
            return Err(Unselectable::Stratum);
        }
        if self.looped {
            return Err(Unselectable::Loop);
        }
        if !self.reach.is_reachable() {
            return Err(Unselectable::Unreachable);
        }
        Ok(())
    }
}

/// What a source tells the system.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SourceUpdate {
    /// What it is now.
    pub snapshot: ServerSnapshot,
    /// Its filter's word to the controller, where it took a measurement.
    pub message: Option<SourceMessage>,
    /// The measurement an answer made, whether or not the filter took it:
    /// what a fault's diagnosis and a replay of the filter read (roadmap
    /// M5.239).
    pub measured: Option<Measurement<SignedDuration>>,
}

/// What a server's source asks the caller to do.
#[derive(Debug, Clone, PartialEq)]
pub enum SourceAction {
    /// Send these bytes to the server.
    Send(Vec<u8>),
    /// Hand this to the system.
    UpdateSystem(SourceUpdate),
    /// Call [`Source::handle_timer`] after this long.
    SetTimer(Duration),
    /// Start again from the key exchange: no cookie is left, the server
    /// stopped answering, or it no longer opens the cookies.
    Reset,
    /// Stop asking this server: it refused this client, authenticated.
    Demobilise,
    /// The server's answer to the request out, authenticated, was not
    /// taken, and why: the caller says so.
    Untaken(Untaken),
    /// Say that what came measured nothing, and why: nothing else is to be
    /// done of it.
    Unmeasured(Unmeasured),
}

atomos_error::error! {
    /// Why an answer of the server's, sealed under the session's key and
    /// answering the request out, was not taken.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Untaken {
        /// A time with a transmit timestamp of nought, which RFC 5905
        /// appendix A.5.1's receive check takes for no time at all.
        #[error("it answered with a transmit timestamp of nought, which is no time")]
        Untimed,
    }
}

atomos_error::error! {
    /// Why what came from a server measured nothing (RFC 5905 section 8's
    /// checks, RFC 8915's seal): the source's own word, for its diagnostics.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unmeasured {
        /// Its authenticator does not open under the session's key: nobody's
        /// word.
        #[error("its seal does not open under the session's key")]
        Unopened,
        /// It does not read as an NTP packet of version 4 at all, by the
        /// reader's word: another version, cut short, or framed wrong.
        #[error("it does not read as an answer: {0}")]
        Unread(String),
        /// No request was out: answered already, none sent, or let go at a
        /// step of the clock.
        #[error("no request of the source's was waiting for an answer")]
        Unawaited,
        /// It came after its request's window.
        #[error("it came after the window of its request")]
        Late,
        /// It answers no request out: an old one's, a replay, or anybody's.
        #[error("it answers no request the source has out")]
        Foreign,
        /// A first negative acknowledgement (RFC 8915 section 5.7), taken as an
        /// answer lost; a second in a row starts a new key exchange.
        #[error("the server could not open the cookie (NTSN), taken once as an answer lost")]
        NegativeAcknowledgement,
        /// The kiss `RATE`: asked too often, the poll interval raised.
        #[error("the server asked to be asked less often (RATE): the poll interval raised")]
        Rate,
        /// Another kiss, or a server that keeps no time -- `INIT`, its alarm --
        /// by its code.
        #[error("the kiss {}", .0.as_slice().escape_ascii())]
        Kiss([u8; 4]),
        /// A stratum past sixteen, which no server keeping time has.
        #[error("its stratum {0} is past sixteen")]
        Stratum(u8),
        /// Not a server's answer: of the mode of this number (RFC 5905
        /// section 7.3; a server's is 4).
        #[error("its mode is {0}, not a server's, 4")]
        Mode(u8),
    }
}

/// What the status record says of a source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObservableSourceState {
    /// What its filter knows.
    pub timedata: ObservableSourceTimedata,
    /// How many requests have gone since its last answer.
    pub unanswered_polls: u32,
    /// How often it is asked.
    pub poll_interval: PollInterval,
    /// How many cookies it holds.
    pub nts_cookies: usize,
}

/// A server, asked over NTS.
#[derive(Debug)]
pub struct Source {
    /// The session the key exchange agreed.
    nts: NtsSession,
    /// The poll interval of the last request.
    last_poll_interval: PollInterval,
    /// The shortest the server lets itself be asked at, raised by its
    /// `RATE` kiss.
    remote_min_poll_interval: PollInterval,
    /// The request an answer is waited for, and until when.
    current_request: Option<(RequestIdentifier, MonotonicInstant)>,
    /// Whether the last answer was a negative acknowledgement.
    negatively_acknowledged: bool,
    /// Whether its latest answers were sealed `RATE` kisses: the source
    /// kept, never reset for want of reach, until an answer of another
    /// kind comes.
    rated: bool,
    /// The server's stratum.
    stratum: u8,
    /// The server's reference.
    reference_id: ReferenceId,
    /// Where it is asked.
    address: SocketAddr,
    /// The reference identifier a server following this machine answers
    /// with: that of the address its requests leave from.
    following: ReferenceId,
    /// Whether its last answer was of a server following this machine.
    looped: bool,
    /// Whether it answers.
    reach: Reach,
    /// How many requests have gone.
    tries: usize,
    /// Its filter.
    controller: TwoWaySourceController,
    /// How it is asked.
    configuration: SourceConfiguration,
}

impl Source {
    /// A source of the server at `address`, asked from `local`, filtered
    /// by `controller`, its session `nts`; and its first action, a timer
    /// of nought.
    pub(crate) fn new(
        (local, address): (IpAddr, SocketAddr),
        configuration: SourceConfiguration,
        controller: TwoWaySourceController,
        nts: NtsSession,
    ) -> (Self, Vec<SourceAction>) {
        (
            Self {
                nts,
                last_poll_interval: configuration.initial_poll_interval,
                remote_min_poll_interval: configuration.poll_interval_limits.min,
                current_request: None,
                negatively_acknowledged: false,
                rated: false,
                stratum: MAX_STRATUM,
                reference_id: ReferenceId::NONE,
                address,
                following: ReferenceId::of_address(local),
                looped: false,
                reach: Reach::default(),
                tries: 0,
                controller,
                configuration,
            },
            vec![SourceAction::SetTimer(Duration::ZERO)],
        )
    }

    /// What it is now.
    #[must_use]
    pub const fn snapshot(&self) -> ServerSnapshot {
        ServerSnapshot {
            address: self.address,
            poll_interval: self.last_poll_interval,
            reach: self.reach,
            stratum: self.stratum,
            reference_id: self.reference_id,
            looped: self.looped,
        }
    }

    /// What the status record says of it.
    #[must_use]
    pub fn observe(&self) -> ObservableSourceState {
        ObservableSourceState {
            timedata: self.controller.observe(),
            unanswered_polls: self.reach.unanswered_polls(),
            poll_interval: self.last_poll_interval,
            nts_cookies: self.nts.cookies.len(),
        }
    }

    /// The interval it is asked at now: what its filter wants, no
    /// shorter than what the server allows.
    #[must_use]
    pub(crate) fn current_poll_interval(&self) -> PollInterval {
        self.controller
            .desired_poll_interval()
            .max(self.remote_min_poll_interval)
    }

    /// Its timer ran out at `now`: a request, sealed, and the next timer,
    /// a little later than the interval so that the requests cannot be
    /// foretold -- or a reset, where it cannot ask.
    ///
    /// # Errors
    ///
    /// Where the request could not be sealed or no randomness was there.
    pub fn handle_timer(
        &mut self,
        now: MonotonicInstant,
    ) -> Result<Vec<SourceAction>, packet::Error> {
        // Unreached, it is given up for a new key exchange -- but not
        // while its server answers each request with a sealed `RATE`: the
        // server is there and asks to be asked less, which a new session
        // would not change.
        if !self.reach.is_reachable() && self.tries >= STARTUP_TRIES_THRESHOLD && !self.rated {
            return Ok(vec![SourceAction::Reset]);
        }
        self.reach.poll();
        self.tries = self.tries.saturating_add(1);
        let poll_interval = self.current_poll_interval();
        let Some(cookie) = self.nts.cookies.get() else {
            return Ok(vec![SourceAction::Reset]);
        };
        // Ask for the cookies missing, as many as the request has room
        // for; at least the one this request uses up comes back.
        let room = (LARGEST_REQUEST - REQUEST_MARGIN) / cookie.len().max(1);
        let wanted = self.nts.cookies.gap().min(room).min(usize::from(u8::MAX));
        let Some(placeholders) = wanted
            .checked_sub(1)
            .and_then(|count| u8::try_from(count).ok())
        else {
            // A cookie too large to ask for another with: the server's
            // fault, and a new session is the remedy.
            return Ok(vec![SourceAction::Reset]);
        };
        let (packet, identifier) = Packet::nts_request(cookie, placeholders, poll_interval)?;
        let bytes = packet.write(Some(&self.nts.client_to_server))?;
        self.current_request = Some((identifier, now + POLL_WINDOW));
        self.last_poll_interval = poll_interval;
        let [jitter] = atomos_cryptography::random::public_array::<1>()?;
        let factor = 1.01 + 0.04 * f64::from(jitter) / 255.0;
        Ok(vec![
            SourceAction::Send(bytes),
            SourceAction::UpdateSystem(SourceUpdate {
                snapshot: self.snapshot(),
                message: None,
                measured: None,
            }),
            SourceAction::SetTimer(poll_interval.as_system_duration().mul_f64(factor)),
        ])
    }

    /// The controller's word taken in. After a step, or one in doubt, the
    /// request out is waited for no more: its answer -- in flight, or
    /// already queued with a time read before the step -- measures the
    /// clock as it was, which the filter has moved past.
    pub fn handle_system_update(&mut self, message: &ControllerMessage) {
        if matches!(
            message,
            ControllerMessage::Step { .. } | ControllerMessage::Restart
        ) {
            self.current_request = None;
        }
        self.controller.handle_message(message);
    }

    /// `bytes` came from the server at `now`, the request having left at
    /// `send` and the answer arrived at `receive` on the clock kept.
    pub fn handle_incoming(
        &mut self,
        bytes: &[u8],
        now: MonotonicInstant,
        send: Timestamp,
        receive: Timestamp,
    ) -> Vec<SourceAction> {
        // Nothing is opened but what claims to answer the request out, as
        // read in the clear: a request waited for still, its origin
        // timestamp, and no unique identifier of another request's -- so
        // that a packet anybody sends costs no opening. One whose
        // authenticator then does not open is nobody's word. One with none
        // is the server's only where it is the negative acknowledgement,
        // which carries none (RFC 8915 section 5.7): believed only as far
        // as such a kiss is below. A packet that measures nothing says why.
        let identifier = match self.current_request {
            Some((identifier, until)) if until >= now => identifier,
            Some(_) => return vec![SourceAction::Unmeasured(Unmeasured::Late)],
            None => return vec![SourceAction::Unmeasured(Unmeasured::Unawaited)],
        };
        let unopened = match packet::read_unopened(bytes) {
            Ok(unopened) => unopened,
            Err(error) => {
                return vec![SourceAction::Unmeasured(Unmeasured::Unread(
                    error.to_string(),
                ))];
            }
        };
        if !unopened.claims_to_answer(&identifier) {
            return vec![SourceAction::Unmeasured(Unmeasured::Foreign)];
        }
        let packet = match packet::read(bytes, &self.nts.server_to_client) {
            Ok(packet) => packet,
            Err(packet::Error::Unsealed) if unopened.is_kiss_ntsn() => unopened,
            // Unsealed and no negative acknowledgement: nothing in it
            // answers the request out as the server's word.
            Err(packet::Error::Unsealed) => {
                return vec![SourceAction::Unmeasured(Unmeasured::Foreign)];
            }
            Err(packet::Error::Unauthenticated) => {
                return vec![SourceAction::Unmeasured(Unmeasured::Unopened)];
            }
            Err(error) => {
                return vec![SourceAction::Unmeasured(Unmeasured::Unread(
                    error.to_string(),
                ))];
            }
        };
        if !packet.answers(&identifier) {
            // Not an answer to the request out: an old one, a replay, or
            // anybody's. Even a kiss is not taken from it.
            return vec![SourceAction::Unmeasured(Unmeasured::Foreign)];
        }
        if packet.is_kiss_ntsn() {
            // The server could not open the cookie (RFC 8915 section
            // 5.7). Anybody on the path can say so, so once is taken for
            // a lost answer and the next request goes with another
            // cookie; twice in a row, the server has new keys -- a router
            // pair failed over -- and a new key exchange is the remedy.
            if self.negatively_acknowledged {
                return vec![SourceAction::Reset];
            }
            self.negatively_acknowledged = true;
            return vec![SourceAction::Unmeasured(
                Unmeasured::NegativeAcknowledgement,
            )];
        }
        self.negatively_acknowledged = false;
        self.rated = packet.is_kiss_rate();
        if self.rated {
            let mut actions = self.rated(&packet);
            actions.push(SourceAction::Unmeasured(Unmeasured::Rate));
            actions
        } else if packet.is_kiss_rstr() || packet.is_kiss_deny() {
            // Sealed under the session's key: the server's own word.
            vec![SourceAction::Demobilise]
        } else if packet.is_kiss() {
            vec![SourceAction::Unmeasured(Unmeasured::Kiss(
                packet.reference_id().to_bytes(),
            ))]
        } else if packet.stratum() > MAX_STRATUM {
            vec![SourceAction::Unmeasured(Unmeasured::Stratum(
                packet.stratum(),
            ))]
        } else if packet.mode() != AssociationMode::Server {
            vec![SourceAction::Unmeasured(Unmeasured::Mode(
                packet.mode().to_bits(),
            ))]
        } else if packet.transmit_timestamp() == Timestamp::default() {
            // RFC 5905 appendix A.5.1's receive check: a transmit timestamp
            // of nought is no time. The request is answered all the same,
            // and the source not reached by it.
            self.current_request = None;
            vec![SourceAction::Untaken(Untaken::Untimed)]
        } else if packet.stratum() > 1 && packet.reference_id() == self.following {
            self.followed(&packet)
        } else {
            self.process_message(&packet, now, send, receive)
        }
    }

    /// The kiss `RATE`, sealed under the session's key: the server asks to
    /// be asked less often (RFC 5905 section 7.4) -- the source's interval
    /// raised, at least doubled, and the source kept with the cookies the
    /// kiss carries, so that a storm of them makes no new key exchange. A
    /// kiss gives no time, so it is no reach (RFC 5905's reference
    /// implementation stops a packet of stratum 0 before its reach is
    /// counted): a server that answers only `RATE` leaves the selection
    /// once its reach has drained, and comes back with its next timed
    /// answer. Only `DENY` and `RSTR` give a server up.
    fn rated(&mut self, packet: &Packet) -> Vec<SourceAction> {
        self.remote_min_poll_interval = self
            .remote_min_poll_interval
            .doubled(self.configuration.poll_interval_limits)
            .max(self.last_poll_interval);
        self.current_request = None;
        for cookie in packet.new_cookies() {
            self.nts.cookies.store(cookie.to_vec());
        }
        vec![SourceAction::UpdateSystem(SourceUpdate {
            snapshot: self.snapshot(),
            message: None,
            measured: None,
        })]
    }

    /// An answer of a server that follows this machine -- its reference
    /// is the address this machine asks from, which only a server of
    /// stratum 2 or more names (RFC 5905 section 7.3) -- not measured:
    /// the server reached, its cookies kept, and the source not to be
    /// selected until it follows another.
    fn followed(&mut self, packet: &Packet) -> Vec<SourceAction> {
        self.reach.received_packet();
        self.current_request = None;
        self.stratum = packet.stratum();
        self.reference_id = packet.reference_id();
        self.looped = true;
        for cookie in packet.new_cookies() {
            self.nts.cookies.store(cookie.to_vec());
        }
        vec![SourceAction::UpdateSystem(SourceUpdate {
            snapshot: self.snapshot(),
            message: None,
            measured: None,
        })]
    }

    /// An answer taken: the server reached, its measurement filtered, its
    /// cookies kept.
    fn process_message(
        &mut self,
        packet: &Packet,
        now: MonotonicInstant,
        send: Timestamp,
        receive: Timestamp,
    ) -> Vec<SourceAction> {
        self.reach.received_packet();
        self.current_request = None;
        self.stratum = packet.stratum();
        self.reference_id = packet.reference_id();
        self.looped = false;
        let measured = Measurement::of(packet, send, receive, now);
        let message = self.controller.handle_measurement(measured);
        for cookie in packet.new_cookies() {
            self.nts.cookies.store(cookie.to_vec());
        }
        vec![SourceAction::UpdateSystem(SourceUpdate {
            snapshot: self.snapshot(),
            message,
            measured: Some(measured),
        })]
    }
}

/// What a clock read directly tells the system.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OneWaySourceUpdate {
    /// Its stratum: nought, a reference clock.
    pub stratum: u8,
    /// Its filter's word to the controller.
    pub message: Option<SourceMessage>,
}

/// A clock read directly: the hypervisor's, which the caller reads and
/// hands in as measurements.
#[derive(Debug)]
pub struct OneWaySource {
    /// Its filter.
    controller: OneWaySourceController,
}

impl OneWaySource {
    /// The source filtered by `controller`.
    pub(crate) const fn new(controller: OneWaySourceController) -> Self {
        Self { controller }
    }

    /// A reading taken in.
    pub fn handle_measurement(&mut self, measurement: Measurement<()>) -> OneWaySourceUpdate {
        OneWaySourceUpdate {
            stratum: measurement.stratum,
            message: self.controller.handle_measurement(measurement),
        }
    }

    /// The controller's word taken in.
    pub fn handle_system_update(&mut self, message: &ControllerMessage) {
        self.controller.handle_message(message);
    }

    /// What the status record says of it.
    #[must_use]
    pub fn observe(&self) -> ObservableSourceTimedata {
        self.controller.observe()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::{IpAddr, SocketAddr};
    use std::time::Duration;

    use atomos_cryptography::nts::{Algorithm, Key};
    use atomos_cryptography::tls::Validity;
    use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

    use super::{
        Measurement, NtsSession, OneWaySourceUpdate, POLL_WINDOW, Reach, Source, SourceAction,
        Unmeasured, Unselectable, Untaken,
    };
    use crate::algorithm::kalman::{AlgorithmConfiguration, ControllerMessage};
    use crate::configuration::{Operator, SourceConfiguration, SourceId, Synchronisation};
    use crate::identifiers::ReferenceId;
    use crate::packet::Answer;
    use crate::packet::tests::{
        answer, answer_in, key, negative_acknowledgement, request, said, with_fields,
    };
    use crate::packet::{AssociationMode, ExtensionField, LeapIndicator};
    use crate::system::System;
    use crate::time::{MonotonicInstant, PollInterval, SignedDuration, Timestamp};

    /// A session of the tests' key both ways, and `count` cookies of
    /// `length` bytes.
    pub(crate) fn session(count: u8, length: usize) -> NtsSession {
        NtsSession::new(
            key(),
            key(),
            (0..count).map(|cookie| vec![cookie; length]).collect(),
        )
    }

    /// The address the tests' sources ask.
    pub(crate) fn address() -> SocketAddr {
        SocketAddr::from(([192, 0, 2, 1], 123))
    }

    /// The address the tests' sources ask from.
    pub(crate) fn local() -> IpAddr {
        IpAddr::from([192, 0, 2, 100])
    }

    /// A source of operator nought in a system of its own.
    fn mobilised(nts: NtsSession) -> (System, Source) {
        mobilised_from(local(), nts)
    }

    /// A source of operator nought in a system of its own, asked from
    /// `from`.
    fn mobilised_from(from: IpAddr, nts: NtsSession) -> (System, Source) {
        let mut system = System::new(
            Synchronisation::default(),
            AlgorithmConfiguration::default(),
            0.0,
        );
        let (source, actions) = system.create_ntp_source(
            SourceId(0),
            (Some(Operator(0)), Validity::Current),
            SourceConfiguration::default(),
            (from, address()),
            nts,
        );
        assert_eq!(actions, [SourceAction::SetTimer(Duration::ZERO)]);
        (system, source)
    }

    /// The request a timer at `now` makes, its bytes.
    pub(crate) fn polled(source: &mut Source, now: MonotonicInstant) -> Vec<u8> {
        let actions = source.handle_timer(now).expect("a request");
        let [
            SourceAction::Send(bytes),
            SourceAction::UpdateSystem(_),
            SourceAction::SetTimer(timer),
        ] = actions.as_slice()
        else {
            panic!("a request, an update and a timer: {actions:?}");
        };
        let interval = source.current_poll_interval().as_system_duration();
        assert!(*timer >= interval.mul_f64(1.01) && *timer <= interval.mul_f64(1.05));
        bytes.clone()
    }

    /// The answer of a server `ahead` seconds ahead, to `bytes`, sent at
    /// `send` and received 10 ms later, saying what `told` says, with one
    /// new cookie.
    pub(crate) fn answered(bytes: &[u8], send: Timestamp, ahead: f64, told: Answer) -> Vec<u8> {
        let arrival = send + SignedDuration::from_seconds(ahead + 0.005);
        answer(
            &request(bytes),
            Answer {
                receive: arrival,
                transmit: arrival,
                ..told
            },
            &[vec![9; 100]],
            &key(),
        )
    }

    fn send() -> Timestamp {
        Timestamp::from_seconds_nanoseconds(4_000_000_000, 0)
    }

    fn receive() -> Timestamp {
        send() + SignedDuration::from_seconds(0.010)
    }

    /// Verifies: REQ-TIME-4, REQ-TIME-147. Technique: partition. Oracle: specification.
    #[test]
    fn a_source_asks_with_its_oldest_cookie_sealed_and_room_for_the_missing_ones() {
        let (_, mut source) = mobilised(session(8, 100));
        let bytes = polled(&mut source, MonotonicInstant::now());
        let packet = request(&bytes);
        assert_eq!(packet.mode(), AssociationMode::Client);
        // Seven left after this one: room for the one it uses up.
        let fields = &packet.fields().authenticated;
        assert_eq!(fields.len(), 2, "{fields:?}");
        assert_eq!(source.observe().nts_cookies, 7);
        // With three left, room for six asked.
        let (_, mut short) = mobilised(session(3, 100));
        let packet = request(&polled(&mut short, MonotonicInstant::now()));
        assert_eq!(packet.fields().authenticated.len(), 2 + 5);
    }

    /// Verifies: REQ-TIME-133, REQ-TIME-144. Technique: scenario. Oracle: specification.
    #[test]
    fn an_answer_is_measured_and_its_cookies_kept() {
        let (_, mut source) = mobilised(session(8, 100));
        let now = MonotonicInstant::now();
        let bytes = polled(&mut source, now);
        let actions = source.handle_incoming(
            &answered(&bytes, send(), 2.0, said()),
            now,
            send(),
            receive(),
        );
        let [SourceAction::UpdateSystem(update)] = actions.as_slice() else {
            panic!("an update: {actions:?}");
        };
        assert!(update.message.is_some());
        assert_eq!(update.snapshot.stratum, 1);
        assert_eq!(
            update.snapshot.reference_id,
            ReferenceId::from_bytes(*b"PTB\0")
        );
        assert_eq!(update.snapshot.accept_synchronisation(), Ok(()));
        assert_eq!(source.observe().nts_cookies, 8);
        assert_eq!(source.observe().unanswered_polls, 0);
        let offset = source.observe().timedata.offset.to_seconds();
        assert!((offset - 2.0).abs() < 1e-6, "{offset}");
        // The same answer again is no answer: the request is answered.
        let again = answered(&bytes, send(), 2.0, said());
        assert_eq!(
            source.handle_incoming(&again, now, send(), receive()),
            [SourceAction::Unmeasured(Unmeasured::Unawaited)]
        );
    }

    /// Verifies: REQ-TIME-64. Technique: partition. Oracle: specification.
    #[test]
    fn a_server_that_names_the_address_asked_from_as_its_reference_is_a_loop() {
        // IPv4's reference is the address itself; IPv6's the first four
        // bytes of its SHA-256 (identifiers.rs): either is told.
        for from in [local(), IpAddr::from([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x64])] {
            let (_, mut source) = mobilised_from(from, session(8, 100));
            let now = MonotonicInstant::now();
            let following = Answer {
                stratum: 2,
                reference_id: ReferenceId::of_address(from),
                ..said()
            };
            let bytes = polled(&mut source, now);
            let actions = source.handle_incoming(
                &answered(&bytes, send(), 2.0, following),
                now,
                send(),
                receive(),
            );
            // Not measured, and not to be selected -- but reached, its
            // cookie replaced.
            let [SourceAction::UpdateSystem(update)] = actions.as_slice() else {
                panic!("an update: {actions:?}");
            };
            assert_eq!(update.message, None);
            assert!(update.snapshot.looped);
            assert_eq!(
                update.snapshot.accept_synchronisation(),
                Err(Unselectable::Loop)
            );
            assert!(
                Unselectable::Loop
                    .to_string()
                    .contains("follows this machine")
            );
            assert_eq!(source.observe().nts_cookies, 8);
            assert_eq!(source.observe().unanswered_polls, 0);
            // Following another again, it is measured and selectable.
            let bytes = polled(&mut source, now);
            let actions = source.handle_incoming(
                &answered(
                    &bytes,
                    send(),
                    2.0,
                    Answer {
                        stratum: 2,
                        ..said()
                    },
                ),
                now,
                send(),
                receive(),
            );
            let [SourceAction::UpdateSystem(update)] = actions.as_slice() else {
                panic!("an update: {actions:?}");
            };
            assert!(update.message.is_some());
            assert_eq!(update.snapshot.accept_synchronisation(), Ok(()));
        }
    }

    /// Verifies: REQ-TIME-64. Technique: boundary. Oracle: specification.
    #[test]
    fn a_primary_server_whose_code_reads_as_the_address_asked_from_is_no_loop() {
        // A stratum 1 server's reference is a code of its clock, four
        // ASCII bytes, which may read as any IPv4 address: "GPS\0" is
        // 71.80.83.0.
        let from = IpAddr::from(*b"GPS\0");
        let (_, mut source) = mobilised_from(from, session(8, 100));
        let now = MonotonicInstant::now();
        let bytes = polled(&mut source, now);
        let primary = Answer {
            stratum: 1,
            reference_id: ReferenceId::from_bytes(*b"GPS\0"),
            ..said()
        };
        let actions = source.handle_incoming(
            &answered(&bytes, send(), 2.0, primary),
            now,
            send(),
            receive(),
        );
        let [SourceAction::UpdateSystem(update)] = actions.as_slice() else {
            panic!("an update: {actions:?}");
        };
        assert!(update.message.is_some());
        assert!(!update.snapshot.looped);
    }

    /// Verifies: REQ-TIME-179. Technique: partition, state-transition. Oracle: specification.
    #[test]
    fn an_answer_to_a_request_sent_before_a_step_is_not_measured() {
        for message in [
            ControllerMessage::Step { steer: 3.0 },
            ControllerMessage::Restart,
        ] {
            let (_, mut source) = mobilised(session(8, 100));
            let now = MonotonicInstant::now();
            let bytes = polled(&mut source, now);
            source.handle_system_update(&message);
            let answer = answered(&bytes, send(), 2.0, said());
            assert_eq!(
                source.handle_incoming(&answer, now, send(), receive()),
                [SourceAction::Unmeasured(Unmeasured::Unawaited)]
            );
        }
        // A change of the frequency leaves the request waited for.
        let (_, mut source) = mobilised(session(8, 100));
        let now = MonotonicInstant::now();
        let bytes = polled(&mut source, now);
        source.handle_system_update(&ControllerMessage::FrequencyChange {
            steer: 1e-6,
            time: send(),
        });
        let answer = answered(&bytes, send(), 2.0, said());
        assert!(measured(&source.handle_incoming(
            &answer,
            now,
            send(),
            receive()
        )));
    }

    /// Verifies: REQ-TIME-5, REQ-TIME-144, REQ-TIME-262. Technique: partition, fault-injection. Oracle: specification.
    #[test]
    fn late_unsealed_and_foreign_answers_are_ignored() {
        let (_, mut source) = mobilised(session(8, 100));
        let now = MonotonicInstant::now();
        let bytes = polled(&mut source, now);
        let good = answered(&bytes, send(), 0.0, said());
        // After the window.
        let late = now + Duration::from_secs(6);
        assert_eq!(
            source.handle_incoming(&good, late, send(), receive()),
            [SourceAction::Unmeasured(Unmeasured::Late)]
        );
        // Not sealed by the session's key.
        let mut changed = good.clone();
        let last = changed.len() - 1;
        changed[last] ^= 1;
        assert_eq!(
            source.handle_incoming(&changed, now, send(), receive()),
            [SourceAction::Unmeasured(Unmeasured::Unopened)]
        );
        // Not read at all, each by why: another version, the header cut
        // short -- not taken for a seal that did not open.
        let mut version_5 = good.clone();
        version_5[0] = (version_5[0] & 0b1100_0111) | (5 << 3);
        for (bytes, why) in [
            (
                version_5,
                "it does not read as an answer: an NTP packet of version 5, which is no \
                 version it is read in here",
            ),
            (
                good[..40].to_vec(),
                "it does not read as an answer: an NTP packet cut short, or a field framed \
                 past its end",
            ),
        ] {
            let actions = source.handle_incoming(&bytes, now, send(), receive());
            let [SourceAction::Unmeasured(reason @ Unmeasured::Unread(_))] = actions.as_slice()
            else {
                panic!("{why}: {actions:?}");
            };
            assert_eq!(reason.to_string(), why);
        }
        // An answer to another request.
        let (_, mut other) = mobilised(session(8, 100));
        let foreign = answered(&polled(&mut other, now), send(), 0.0, said());
        assert_eq!(
            source.handle_incoming(&foreign, now, send(), receive()),
            [SourceAction::Unmeasured(Unmeasured::Foreign)]
        );
        // Nothing waited for.
        let (_, mut idle) = mobilised(session(8, 100));
        assert_eq!(
            idle.handle_incoming(&good, now, send(), receive()),
            [SourceAction::Unmeasured(Unmeasured::Unawaited)]
        );
    }

    /// A key of neither end of the tests' sessions.
    fn another_key() -> Key {
        Key::new(Algorithm::SivCmac256, atomos_secret::bytes(&[3; 32])).expect("a key")
    }

    /// Whether `actions` are an answer measured: an update of the system
    /// alone.
    fn measured(actions: &[SourceAction]) -> bool {
        matches!(actions, [SourceAction::UpdateSystem(_)])
    }

    /// Verifies: REQ-TIME-5. Technique: decision-table. Oracle: specification.
    ///
    /// Whether a source takes an answer to its request out, by two
    /// conditions: N, it is NTS's negative acknowledgement, the kiss NTSN;
    /// S, its seal -- an authenticator that opens under the session's
    /// server-to-client key, one sealed under another key, or none. The
    /// row and RFC 8915 sections 5.6 and 5.7: an answer that is no negative
    /// acknowledgement is taken only where its authenticator opens; a
    /// negative acknowledgement, which a server sends unsealed, is taken
    /// unsealed or opened, never under an authenticator that does not
    /// open. Taken is what the source does with it: a time is measured; a
    /// negative acknowledgement is counted, so that a genuine one after it
    /// starts a new key exchange. Rows: 1 not N, opens -> taken; 2 not N,
    /// another key -> refused; 3 not N, none -> refused; 4 N, none ->
    /// taken; 5 N, another key -> refused; 6 N, opens -> taken. Pairs: N
    /// decides alone in rows 3/4; S in rows 1/2 and 1/3, and in rows 6/5
    /// and 4/5.
    #[test]
    fn a_source_takes_an_answer_only_opened_under_its_key_or_an_unsealed_refusal() {
        enum Seal {
            Opens,
            Another,
            Unsealed,
        }
        let now = MonotonicInstant::now();
        for (row, negative, seal, taken) in [
            ("1: not N, opens", false, Seal::Opens, true),
            ("2: not N, another key", false, Seal::Another, false),
            ("3: not N, none", false, Seal::Unsealed, false),
            ("4: N, none", true, Seal::Unsealed, true),
            ("5: N, another key", true, Seal::Another, false),
            ("6: N, opens", true, Seal::Opens, true),
        ] {
            let (_, mut source) = mobilised(session(8, 100));
            let asked = request(&polled(&mut source, now));
            let time = Answer {
                receive: send(),
                transmit: send(),
                ..said()
            };
            let told = if negative {
                Answer {
                    stratum: 0,
                    reference_id: ReferenceId::KISS_NTSN,
                    ..time
                }
            } else {
                time
            };
            let bytes = match seal {
                Seal::Opens => answer(&asked, told, &[vec![9; 100]], &key()),
                Seal::Another => answer(&asked, told, &[vec![9; 100]], &another_key()),
                Seal::Unsealed if negative => negative_acknowledgement(&asked),
                Seal::Unsealed => {
                    // The negative acknowledgement's bytes made a time's:
                    // stratum one and a reference, its identifier as it
                    // was, untrusted.
                    let mut bytes = negative_acknowledgement(&asked);
                    bytes[1] = 1;
                    bytes[12..16].copy_from_slice(b"PTB\0");
                    bytes
                }
            };
            let actions = source.handle_incoming(&bytes, now, send(), receive());
            let genuine = negative_acknowledgement(&asked);
            let took = measured(&actions)
                || (actions
                    == [SourceAction::Unmeasured(
                        Unmeasured::NegativeAcknowledgement,
                    )]
                    && source.handle_incoming(&genuine, now, send(), receive())
                        == [SourceAction::Reset]);
            assert_eq!(took, taken, "{row}: {actions:?}");
            if !taken {
                // Refused as nobody's word: a seal that does not open, or
                // none, whose identifier answers nothing, being untrusted.
                let why = match seal {
                    Seal::Unsealed => Unmeasured::Foreign,
                    _ => Unmeasured::Unopened,
                };
                assert_eq!(actions, [SourceAction::Unmeasured(why)], "{row}");
            }
        }
    }

    /// Verifies: REQ-TIME-145. Technique: fault-injection. Oracle: specification.
    ///
    /// Forged cookies injected into a server's answer, one fault at a
    /// time: two cookie fields appended after the authenticator, where
    /// nothing vouches for them -- the answer is taken, its one sealed
    /// cookie kept and neither forged one; the same field slipped in
    /// before the authenticator -- the seal no longer opens and nothing is
    /// taken; and a cookie among the fields authenticated but not
    /// encrypted -- the answer is taken, that cookie not. A source of one
    /// cookie shows what it kept: the request it sends next carries the
    /// sealed cookie, and the timer after that finds none left.
    #[test]
    fn cookies_injected_outside_the_authenticator_s_secret_fields_are_never_kept() {
        let forged = [[0x02_u8, 0x04, 0, 104].as_slice(), [7; 100].as_slice()].concat();
        let now = MonotonicInstant::now();
        for (fault, taken) in [
            ("appended after the authenticator", true),
            ("inserted before the authenticator", false),
            ("authenticated in the clear", true),
        ] {
            let (_, mut source) = mobilised(session(1, 100));
            let answer = answered(&polled(&mut source, now), send(), 0.0, said());
            let injected = match fault {
                "appended after the authenticator" => {
                    [answer.as_slice(), forged.as_slice(), forged.as_slice()].concat()
                }
                "inserted before the authenticator" => {
                    [&answer[..48], forged.as_slice(), &answer[48..]].concat()
                }
                _ => {
                    let packet = crate::packet::read(&answer, &key()).expect("read");
                    let mut fields = packet.fields().clone();
                    fields
                        .authenticated
                        .push(ExtensionField::Cookie(vec![7; 100]));
                    with_fields(&packet, fields)
                        .write(Some(&key()))
                        .expect("written")
                }
            };
            let actions = source.handle_incoming(&injected, now, send(), receive());
            assert_eq!(measured(&actions), taken, "{fault}: {actions:?}");
            assert_eq!(source.observe().nts_cookies, usize::from(taken), "{fault}");
            if taken {
                let next = request(&polled(&mut source, now));
                assert!(
                    next.fields()
                        .authenticated
                        .contains(&ExtensionField::Cookie(vec![9; 100])),
                    "{fault}"
                );
            }
            assert_eq!(
                source.handle_timer(now).expect("ran"),
                [SourceAction::Reset],
                "{fault}"
            );
        }
    }

    /// Verifies: REQ-TIME-133. Technique: state-transition. Oracle: specification.
    ///
    /// The states of ntp-proto's client half adopted, first those of its
    /// requests: idle (no request out), waiting (a request out and its
    /// window of 5 s open) and lapsed (a request out, its window past).
    /// Each transition, its target shown by what the source does next:
    /// idle --timer--> waiting (a request sent); waiting --its answer-->
    /// idle (measured); idle --an answer--> idle (the same answer again is
    /// nothing); waiting --its window passing--> lapsed (a late answer is
    /// nothing); lapsed --timer--> waiting (its answer measured); waiting
    /// --a step or a restart of the controller--> idle (its answer is
    /// nothing); waiting --a change of frequency--> waiting (its answer
    /// measured).
    #[test]
    fn a_source_s_requests_go_from_idle_to_waiting_and_back_as_ntp_proto_s_do() {
        let now = MonotonicInstant::now();
        let (_, mut source) = mobilised(session(8, 100));
        let bytes = polled(&mut source, now);
        let answer = answered(&bytes, send(), 0.0, said());
        let actions = source.handle_incoming(&answer, now, send(), receive());
        assert!(measured(&actions), "{actions:?}");
        assert_eq!(
            source.handle_incoming(&answer, now, send(), receive()),
            [SourceAction::Unmeasured(Unmeasured::Unawaited)]
        );
        let bytes = polled(&mut source, now);
        let late = now + POLL_WINDOW + POLL_WINDOW;
        let answer = answered(&bytes, send(), 0.0, said());
        assert_eq!(
            source.handle_incoming(&answer, late, send(), receive()),
            [SourceAction::Unmeasured(Unmeasured::Late)]
        );
        let bytes = polled(&mut source, late);
        let answer = answered(&bytes, send(), 0.0, said());
        let actions = source.handle_incoming(&answer, late, send(), receive());
        assert!(measured(&actions), "{actions:?}");
        for (message, kept) in [
            (ControllerMessage::Step { steer: 3.0 }, false),
            (ControllerMessage::Restart, false),
            (
                ControllerMessage::FrequencyChange {
                    steer: 1e-6,
                    time: send(),
                },
                true,
            ),
        ] {
            let (_, mut source) = mobilised(session(8, 100));
            let bytes = polled(&mut source, now);
            source.handle_system_update(&message);
            let answer = answered(&bytes, send(), 0.0, said());
            let actions = source.handle_incoming(&answer, now, send(), receive());
            assert_eq!(measured(&actions), kept, "{message:?}: {actions:?}");
        }
    }

    /// Verifies: REQ-TIME-133. Technique: state-transition. Oracle: specification.
    ///
    /// The states of ntp-proto's client half adopted, then those of its
    /// session: waiting (a request out), refused once (a negative
    /// acknowledgement taken) and the ends, reset (a new key exchange) and
    /// demobilised (the server given up). Each transition, its target
    /// shown by what the source does next: waiting --a negative
    /// acknowledgement--> refused once (nothing done); refused once
    /// --timer--> refused once (a request sent; a negative acknowledgement
    /// of it resets); refused once --a negative acknowledgement--> reset;
    /// refused once --its answer--> idle, the refusal forgotten (measured;
    /// a negative acknowledgement of the next request does nothing);
    /// waiting --DENY or RSTR--> demobilised; idle --timer, with no cookie
    /// left--> reset; idle --timer, three requests from the start
    /// unanswered--> reset.
    #[test]
    fn a_source_s_session_ends_in_a_new_key_exchange_or_gives_up_as_ntp_proto_s_does() {
        let now = MonotonicInstant::now();
        let refusal = |bytes: &[u8]| negative_acknowledgement(&request(bytes));
        let reset = [SourceAction::Reset];
        let (_, mut source) = mobilised(session(8, 100));
        let bytes = polled(&mut source, now);
        assert_eq!(
            source.handle_incoming(&refusal(&bytes), now, send(), receive()),
            [SourceAction::Unmeasured(
                Unmeasured::NegativeAcknowledgement
            )]
        );
        let bytes = polled(&mut source, now);
        assert_eq!(
            source.handle_incoming(&refusal(&bytes), now, send(), receive()),
            reset
        );
        let (_, mut source) = mobilised(session(8, 100));
        let bytes = polled(&mut source, now);
        assert_eq!(
            source.handle_incoming(&refusal(&bytes), now, send(), receive()),
            [SourceAction::Unmeasured(
                Unmeasured::NegativeAcknowledgement
            )]
        );
        let answer = answered(&bytes, send(), 0.0, said());
        let actions = source.handle_incoming(&answer, now, send(), receive());
        assert!(measured(&actions), "{actions:?}");
        let bytes = polled(&mut source, now);
        assert_eq!(
            source.handle_incoming(&refusal(&bytes), now, send(), receive()),
            [SourceAction::Unmeasured(
                Unmeasured::NegativeAcknowledgement
            )]
        );
        for code in [ReferenceId::KISS_DENY, ReferenceId::KISS_RSTR] {
            let (_, mut source) = mobilised(session(8, 100));
            let bytes = polled(&mut source, now);
            let kiss = Answer {
                stratum: 0,
                reference_id: code,
                ..said()
            };
            assert_eq!(
                source.handle_incoming(
                    &answered(&bytes, send(), 0.0, kiss),
                    now,
                    send(),
                    receive()
                ),
                [SourceAction::Demobilise]
            );
        }
        let (_, mut empty) = mobilised(session(0, 100));
        assert_eq!(empty.handle_timer(now).expect("ran"), reset);
        let (_, mut silent) = mobilised(session(8, 100));
        for _ in 0..3 {
            polled(&mut silent, now);
        }
        assert_eq!(silent.handle_timer(now).expect("ran"), reset);
    }

    /// Verifies: REQ-TIME-144. Technique: boundary. Oracle: specification.
    #[test]
    fn an_answer_is_taken_to_the_end_of_its_window_of_five_seconds_and_not_after() {
        // The window's end at three values: a nanosecond before 5 s after
        // the request, 5 s exactly, and a nanosecond after.
        for (after, taken) in [
            (Duration::from_nanos(4_999_999_999), true),
            (Duration::from_secs(5), true),
            (Duration::from_nanos(5_000_000_001), false),
        ] {
            let (_, mut source) = mobilised(session(8, 100));
            let now = MonotonicInstant::now();
            let bytes = polled(&mut source, now);
            let answer = answered(&bytes, send(), 0.0, said());
            let actions = source.handle_incoming(&answer, now + after, send(), receive());
            assert_eq!(
                actions
                    .iter()
                    .any(|action| matches!(action, SourceAction::UpdateSystem(_))),
                taken,
                "{after:?} after the request: {actions:?}"
            );
        }
    }

    /// Verifies: REQ-TIME-146, REQ-TIME-262. Technique: decision-table. Oracle: specification.
    #[test]
    fn kiss_codes_slow_stop_or_are_passed_over() {
        let now = MonotonicInstant::now();
        let kiss = |code: ReferenceId| Answer {
            stratum: 0,
            reference_id: code,
            ..said()
        };
        let (_, mut rated) = mobilised(session(8, 100));
        let bytes = polled(&mut rated, now);
        let before = rated.current_poll_interval();
        let back = answered(&bytes, send(), 0.0, kiss(ReferenceId::KISS_RATE));
        let actions = rated.handle_incoming(&back, now, send(), receive());
        let [
            SourceAction::UpdateSystem(update),
            SourceAction::Unmeasured(Unmeasured::Rate),
        ] = actions.as_slice()
        else {
            panic!("an update, and the kiss said: {actions:?}");
        };
        assert_eq!(update.message, None);
        assert!(!update.snapshot.reach.is_reachable());
        assert!(rated.current_poll_interval() > before);
        for code in [ReferenceId::KISS_DENY, ReferenceId::KISS_RSTR] {
            let (_, mut denied) = mobilised(session(8, 100));
            let bytes = polled(&mut denied, now);
            let back = answered(&bytes, send(), 0.0, kiss(code));
            assert_eq!(
                denied.handle_incoming(&back, now, send(), receive()),
                [SourceAction::Demobilise]
            );
        }
        // An unknown kiss code, a server's alarm that it keeps no time
        // (`INIT`, as `atomos-time serve` answers then), a stratum past
        // sixteen, and a mode other than a server's: each passed over, by
        // its reason.
        let unsynchronised = Answer {
            stratum: 17,
            ..said()
        };
        for (case, reason, said_as) in [
            (0, Unmeasured::Kiss(*b"STEP"), "the kiss STEP"),
            (1, Unmeasured::Kiss(*b"INIT"), "the kiss INIT"),
            (2, Unmeasured::Stratum(17), "its stratum 17 is past sixteen"),
            (3, Unmeasured::Mode(5), "its mode is 5, not a server's, 4"),
        ] {
            let (_, mut passed) = mobilised(session(8, 100));
            let bytes = polled(&mut passed, now);
            let back = match case {
                0 => answered(&bytes, send(), 0.0, kiss(ReferenceId::from_bytes(*b"STEP"))),
                1 => answered(&bytes, send(), 0.0, kiss(ReferenceId::KISS_INIT)),
                2 => answered(&bytes, send(), 0.0, unsynchronised),
                _ => answer_in(&request(&bytes), said(), AssociationMode::Broadcast),
            };
            assert_eq!(
                passed.handle_incoming(&back, now, send(), receive()),
                [SourceAction::Unmeasured(reason.clone())]
            );
            assert_eq!(reason.to_string(), said_as);
            assert!(!passed.snapshot().reach.is_reachable());
        }
    }

    /// Verifies: REQ-TIME-146, REQ-TIME-19. Technique: state-transition. Oracle: specification.
    ///
    /// A source reached, then a storm of sealed `RATE` kisses, one to each
    /// request (RFC 5905 section 7.4: a client asks such a server less
    /// often, and gives it up on `DENY` and `RSTR` alone): every kiss keeps
    /// the source, its cookies as the kiss hands them back, and counts as
    /// no reach -- the reach drains over eight requests, and the source
    /// leaves the selection; its interval rises at each until the longest,
    /// 1024 s, and stays there; and no timer of the storm starts a new key
    /// exchange. A timed answer after the storm is measured; an answer of
    /// any kind but `RATE` ends the storm, and an unreached source is given
    /// up at its next timer as before.
    #[test]
    fn a_storm_of_rate_kisses_slows_the_source_and_keeps_it() {
        let now = MonotonicInstant::now();
        let rate = Answer {
            stratum: 0,
            reference_id: ReferenceId::KISS_RATE,
            ..said()
        };
        let (_, mut source) = mobilised(session(8, 100));
        let bytes = polled(&mut source, now);
        let first = source.handle_incoming(
            &answered(&bytes, send(), 0.0, said()),
            now,
            send(),
            receive(),
        );
        assert!(measured(&first), "{first:?}");
        let mut intervals = Vec::new();
        let mut reached = Vec::new();
        for _ in 0..12 {
            let bytes = polled(&mut source, now);
            let actions = source.handle_incoming(
                &answered(&bytes, send(), 0.0, rate),
                now,
                send(),
                receive(),
            );
            assert!(
                matches!(
                    actions.as_slice(),
                    [
                        SourceAction::UpdateSystem(update),
                        SourceAction::Unmeasured(Unmeasured::Rate),
                    ] if update.message.is_none()
                ),
                "{actions:?}"
            );
            reached.push(source.snapshot().reach.is_reachable());
            assert_eq!(source.observe().nts_cookies, 8);
            intervals.push(source.current_poll_interval());
        }
        let expected: Vec<PollInterval> = (5..=10)
            .chain([10; 6])
            .map(PollInterval::from_exponent)
            .collect();
        assert_eq!(intervals, expected);
        // Reached by the first answer for seven more requests, then
        // drained.
        assert_eq!(reached, [[true; 7].as_slice(), &[false; 5]].concat());
        let bytes = polled(&mut source, now);
        let actions = source.handle_incoming(
            &answered(&bytes, send(), 0.0, said()),
            now,
            send(),
            receive(),
        );
        assert!(measured(&actions), "{actions:?}");
        // A server never reached that answers only `RATE` is kept however
        // many requests go; an answer of another kind ends that -- a time
        // of nought, here, which gives no reach either --, and the next
        // timer gives the source up as an unreached one is.
        let (_, mut kissing) = mobilised(session(8, 100));
        for _ in 0..4 {
            let bytes = polled(&mut kissing, now);
            kissing.handle_incoming(&answered(&bytes, send(), 0.0, rate), now, send(), receive());
        }
        let bytes = polled(&mut kissing, now);
        let untimed = Answer {
            receive: Timestamp::default(),
            transmit: Timestamp::default(),
            ..said()
        };
        let back = answer(&request(&bytes), untimed, &[vec![9; 100]], &key());
        assert_eq!(
            kissing.handle_incoming(&back, now, send(), receive()),
            [SourceAction::Untaken(Untaken::Untimed)]
        );
        assert_eq!(
            kissing.handle_timer(now).expect("a timer"),
            [SourceAction::Reset]
        );
    }

    /// Verifies: REQ-TIME-259. Technique: boundary. Oracle: specification.
    ///
    /// A sealed time answering the request out, by its transmit timestamp
    /// (RFC 5905 appendix A.5.1): nought -- not taken, said why, the source
    /// not reached by it and its request answered, so that the same answer
    /// again is nothing; the least after nought, one unit of 2^-32 s --
    /// measured.
    #[test]
    fn an_answer_without_a_transmit_timestamp_is_not_taken_and_reaches_nothing() {
        let now = MonotonicInstant::now();
        for (transmit, taken) in [
            (Timestamp::default(), false),
            (Timestamp::from_bits([0, 0, 0, 0, 0, 0, 0, 1]), true),
        ] {
            let (_, mut source) = mobilised(session(8, 100));
            let bytes = polled(&mut source, now);
            let told = Answer {
                receive: transmit,
                transmit,
                ..said()
            };
            let back = answer(&request(&bytes), told, &[vec![9; 100]], &key());
            let actions = source.handle_incoming(&back, now, send(), receive());
            if taken {
                assert!(measured(&actions), "{actions:?}");
            } else {
                assert_eq!(actions, [SourceAction::Untaken(Untaken::Untimed)]);
                assert!(!source.snapshot().reach.is_reachable());
                assert_eq!(
                    source.handle_incoming(&back, now, send(), receive()),
                    [SourceAction::Unmeasured(Unmeasured::Unawaited)]
                );
                assert!(
                    Untaken::Untimed
                        .to_string()
                        .contains("transmit timestamp of nought")
                );
            }
        }
    }

    /// Verifies: REQ-TIME-260, REQ-TIME-144. Technique: decision-table. Oracle: specification.
    ///
    /// What claims to answer the request out, as read in the clear, by
    /// three conditions: W, a request is waited for and its window is open;
    /// O, the origin timestamp is the request's transmit timestamp; U, no
    /// unique identifier in the clear is another's. An answer is taken only
    /// where W and O and U; any one false, nothing is taken. Rows: 1 W, O,
    /// U -> taken; 2 not W (no request out) -> nothing; 3 not W (its window
    /// past) -> nothing; 4 not O -> nothing; 5 not U -> nothing. Pairs: W
    /// decides alone in rows 1/2 and 1/3, O in 1/4, U in 1/5. That the
    /// answer is judged so before it is opened is the order of
    /// `handle_incoming` (the row's inspection), and that O and U are read
    /// with no key the packet's own test,
    /// `an_answer_claims_a_request_by_its_origin_and_the_identifiers_in_its_clear`.
    #[test]
    fn only_what_claims_to_answer_the_request_out_is_taken() {
        let now = MonotonicInstant::now();
        for (row, taken) in [
            ("1: W, O, U", true),
            ("2: no request", false),
            ("3: window past", false),
            ("4: not O", false),
            ("5: not U", false),
        ] {
            let (_, mut source) = mobilised(session(8, 100));
            let (_, mut other) = mobilised(session(8, 100));
            let bytes = polled(&mut source, now);
            let foreign = request(&polled(&mut other, now));
            let asked = request(&bytes);
            let at = if row.starts_with('3') {
                now + POLL_WINDOW + Duration::from_nanos(1)
            } else {
                now
            };
            let back = match row.as_bytes()[0] {
                b'4' => {
                    // The request's identifier, another's origin.
                    let forged = with_fields(&foreign, asked.fields().clone());
                    answer(&forged, said_at(), &[vec![9; 100]], &key())
                }
                b'5' => {
                    // The request's origin, another's identifier.
                    let forged = with_fields(&asked, foreign.fields().clone());
                    answer(&forged, said_at(), &[vec![9; 100]], &key())
                }
                _ => answer(&asked, said_at(), &[vec![9; 100]], &key()),
            };
            if row.starts_with('2') {
                let (_, mut idle) = mobilised(session(8, 100));
                assert_eq!(
                    idle.handle_incoming(&back, at, send(), receive()),
                    [SourceAction::Unmeasured(Unmeasured::Unawaited)],
                    "{row}"
                );
                continue;
            }
            let actions = source.handle_incoming(&back, at, send(), receive());
            assert_eq!(measured(&actions), taken, "{row}: {actions:?}");
        }
        // What is no packet at all, shorter than a header, while a request
        // is out: nothing taken, and the request still waited for.
        let (_, mut source) = mobilised(session(8, 100));
        let bytes = polled(&mut source, now);
        let actions = source.handle_incoming(&[0; 47], now, send(), receive());
        assert!(
            matches!(
                actions.as_slice(),
                [SourceAction::Unmeasured(Unmeasured::Unread(_))]
            ),
            "{actions:?}"
        );
        // One that claims the request -- its origin, and no identifier in
        // the clear that differs -- but carries no unique identifier at
        // all, sealed or not: opened, and not taken (RFC 8915 section 5.7).
        let asked = request(&bytes);
        let mut fields = asked.fields().clone();
        fields
            .authenticated
            .retain(|field| !matches!(field, ExtensionField::UniqueIdentifier(_)));
        let anonymous = answer(
            &with_fields(&asked, fields),
            said_at(),
            &[vec![9; 100]],
            &key(),
        );
        assert_eq!(
            source.handle_incoming(&anonymous, now, send(), receive()),
            [SourceAction::Unmeasured(Unmeasured::Foreign)]
        );
        let back = answer(&asked, said_at(), &[vec![9; 100]], &key());
        let actions = source.handle_incoming(&back, now, send(), receive());
        assert!(measured(&actions), "{actions:?}");
    }

    /// What the tests' server says of a time, its receive and transmit
    /// timestamps set.
    fn said_at() -> Answer {
        Answer {
            receive: send(),
            transmit: send(),
            ..said()
        }
    }

    #[test]
    fn a_server_s_root_dispersion_is_read_as_five_of_its_deviations() {
        // Verifies: RFC 5905 sections 4 and 7.3 -- a root dispersion is a
        // bound -- read as statime-ntp 2.0.0 reads it, five standard
        // deviations (decision 0153). Technique: known answer at the
        // field's boundary of exactness. Oracle: the short format's bits,
        // 0x00000140 = 320 / 65536 s, whose fifth is 2^-10 s exactly.
        let mut bytes = [0_u8; 48];
        bytes[0] = (4 << 3) | 4;
        bytes[1] = 2;
        bytes[8..12].copy_from_slice(&[0, 0, 0x01, 0x40]);
        let packet = crate::packet::read_unopened(&bytes).expect("a packet");
        assert_eq!(
            packet.root_dispersion(),
            SignedDuration::from_bits_short([0, 0, 0x01, 0x40])
        );
        let measured = Measurement::of(&packet, send(), send(), MonotonicInstant::now());
        assert_eq!(
            measured.root_uncertainty,
            SignedDuration::from_seconds(1.0 / 1024.0)
        );
        // A server's bound of nought is no deviation at all.
        bytes[8..12].copy_from_slice(&[0; 4]);
        let packet = crate::packet::read_unopened(&bytes).expect("a packet");
        let measured = Measurement::of(&packet, send(), send(), MonotonicInstant::now());
        assert_eq!(measured.root_uncertainty, SignedDuration::ZERO);
    }

    #[test]
    fn an_answer_with_no_authenticator_is_believed_only_as_a_negative_acknowledgement() {
        // Verifies: RFC 8915 section 5.7 -- a client reads an answer only
        // where it is sealed under the session's key, but for NTS's negative
        // acknowledgement, which carries no authenticator. Technique:
        // partition of the unsealed answers -- the time, plain, and the kiss
        // NTSN. Oracle: the section's text: the time unsealed is nobody's
        // word, and moves nothing.
        let (_, mut source) = mobilised(session(8, 100));
        let now = MonotonicInstant::now();
        let bytes = polled(&mut source, now);
        let plain = request(&bytes).plain_answer(&Answer {
            receive: receive(),
            transmit: receive(),
            ..said()
        });
        assert_eq!(
            source.handle_incoming(&plain, now, send(), receive()),
            [SourceAction::Unmeasured(Unmeasured::Foreign)]
        );
        // Nor does it end the request's wait: the sealed answer that follows
        // is taken.
        let good = answered(&bytes, send(), 0.0, said());
        assert_eq!(
            source.handle_incoming(&good, now, send(), receive()).len(),
            1
        );
    }

    /// Verifies: REQ-TIME-19. Technique: state-transition. Oracle: specification.
    #[test]
    fn two_negative_acknowledgements_in_a_row_start_a_new_key_exchange() {
        let (_, mut source) = mobilised(session(8, 100));
        let now = MonotonicInstant::now();
        let bytes = polled(&mut source, now);
        let nak = negative_acknowledgement(&request(&bytes));
        assert_eq!(
            source.handle_incoming(&nak, now, send(), receive()),
            [SourceAction::Unmeasured(
                Unmeasured::NegativeAcknowledgement
            )]
        );
        // An answer between them clears the first.
        let good = answered(&bytes, send(), 0.0, said());
        assert_eq!(
            source.handle_incoming(&good, now, send(), receive()).len(),
            1
        );
        let bytes = polled(&mut source, now);
        let nak = negative_acknowledgement(&request(&bytes));
        assert_eq!(
            source.handle_incoming(&nak, now, send(), receive()),
            [SourceAction::Unmeasured(
                Unmeasured::NegativeAcknowledgement
            )]
        );
        let bytes = polled(&mut source, now);
        let nak = negative_acknowledgement(&request(&bytes));
        assert_eq!(
            source.handle_incoming(&nak, now, send(), receive()),
            [SourceAction::Reset]
        );
    }

    /// Verifies: REQ-TIME-19. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_source_with_no_cookie_or_no_answer_or_no_room_starts_again() {
        let now = MonotonicInstant::now();
        let (_, mut empty) = mobilised(session(0, 100));
        assert_eq!(empty.handle_timer(now).expect("ran"), [SourceAction::Reset]);
        let (_, mut silent) = mobilised(session(8, 100));
        for _ in 0..3 {
            polled(&mut silent, now);
        }
        assert_eq!(
            silent.handle_timer(now).expect("ran"),
            [SourceAction::Reset]
        );
        // A cookie so large that no other fits beside it.
        let (_, mut huge) = mobilised(session(8, 800));
        assert_eq!(huge.handle_timer(now).expect("ran"), [SourceAction::Reset]);
    }

    /// Verifies: REQ-TIME-219. Technique: partition. Oracle: specification.
    #[test]
    fn a_source_is_selectable_only_reached_and_keeping_time() {
        let (_, source) = mobilised(session(8, 100));
        let mut snapshot = source.snapshot();
        assert_eq!(
            snapshot.accept_synchronisation(),
            Err(Unselectable::Stratum)
        );
        snapshot.stratum = 2;
        assert_eq!(
            snapshot.accept_synchronisation(),
            Err(Unselectable::Unreachable)
        );
        assert!(
            Unselectable::Unreachable
                .to_string()
                .contains("not answered")
        );
        assert!(Unselectable::Stratum.to_string().contains("keeps no time"));
        assert_eq!(snapshot.poll_interval, PollInterval::from_exponent(4));
        assert_eq!(snapshot.address, address());
        assert_eq!(source.observe().timedata.uncertainty, SignedDuration::MAX);
        let mut reach = Reach::default();
        reach.received_packet();
        reach.poll();
        reach.poll();
        assert_eq!(reach.unanswered_polls(), 2);
        assert!(format!("{:?}", session(2, 4)).contains("valid: 2"));
    }

    /// Verifies: REQ-TIME-132. Technique: partition. Oracle: specification.
    #[test]
    fn the_hypervisor_s_clock_is_filtered_from_its_readings() {
        let mut system = System::new(
            Synchronisation::default(),
            AlgorithmConfiguration::default(),
            0.0,
        );
        let mut hypervisor = system.create_hypervisor_source(
            SourceId(9),
            SourceConfiguration::default(),
            1e-12,
            1e-6,
        );
        let update = hypervisor.handle_measurement(Measurement {
            delay: (),
            offset: SignedDuration::from_seconds(0.5),
            localtime: send(),
            monotime: MonotonicInstant::now(),
            stratum: 0,
            root_delay: SignedDuration::ZERO,
            root_uncertainty: SignedDuration::ZERO,
            leap: LeapIndicator::NoWarning,
            precision: -30,
        });
        let OneWaySourceUpdate { stratum, message } = update;
        assert_eq!(stratum, 0);
        assert!(message.is_some());
        hypervisor.handle_system_update(&ControllerMessage::Step { steer: 0.5 });
        assert!(hypervisor.observe().offset.to_seconds().abs() < 1e-6);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-TIME-4. Technique: property. Oracle: invariant.
        ///
        /// Any session -- one to eight cookies of any whole number of words
        /// from 12 to 700 bytes, its two keys apart -- and the request its
        /// source sends: it opens under the session's client-to-server key
        /// with every NTS field sealed and none untrusted, carries the
        /// session's oldest cookie and placeholders as long as it (RFC 8915
        /// section 5.7), does not open under the server-to-client key, and
        /// read with no key holds nothing authenticated.
        #[test]
        fn any_request_a_source_sends_is_sealed_under_its_session_s_key(
            count in 1..=8u8,
            words in 3..=175usize,
        ) {
            let length = words * 4;
            let cookies = (0..count).map(|cookie| vec![cookie; length]).collect();
            let (_, mut source) = mobilised(NtsSession::new(key(), another_key(), cookies));
            let bytes = polled(&mut source, MonotonicInstant::now());
            let sent = crate::packet::read(&bytes, &key()).expect("opened");
            prop_assert!(sent.fields().untrusted.is_empty());
            prop_assert!(sent.fields().encrypted.is_empty());
            let [
                ExtensionField::UniqueIdentifier(identifier),
                ExtensionField::Cookie(cookie),
                placeholders @ ..,
            ] = sent.fields().authenticated.as_slice()
            else {
                panic!("an identifier and a cookie first");
            };
            prop_assert_eq!(identifier.len(), 32);
            prop_assert_eq!(cookie, &vec![0; length]);
            let placeholder = ExtensionField::CookiePlaceholder { length };
            let all_placeholders = placeholders.iter().all(|field| *field == placeholder);
            prop_assert!(all_placeholders);
            prop_assert!(matches!(
                crate::packet::read(&bytes, &another_key()),
                Err(crate::packet::Error::Unauthenticated)
            ));
            let unopened = crate::packet::read_unopened(&bytes).expect("read");
            prop_assert!(unopened.fields().authenticated.is_empty());
        }
    }
}
