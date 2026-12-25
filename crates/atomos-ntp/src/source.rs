// SPDX-License-Identifier: Apache-2.0
//
// Follows statime-ntp 2.0.0's src/source.rs (ntp-proto 1.9.0's, before its
// upstream, ntpd-rs, was renamed Statime), by the ntpd-rs and Statime
// contributors (Trifecta Tech Foundation, Tweede Golf), under Apache-2.0 OR
// MIT (ATTRIBUTION.md).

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
    ControllerMessage, INITIAL_SAMPLES, OneWaySourceController, SourceMessage,
    TwoWaySourceController,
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

/// The interval of an initial burst's requests, 2 s: the spacing of RFC
/// 5905's burst (section 13, `BURST`/`iburst`), as ntpd and chrony ask.
/// Not upstream's: ntp-proto 1.9 asks a new source at the shortest poll
/// interval, 16 s, so that the eight samples its filter averages before
/// its Kalman filter starts -- and before any selection takes a source
/// over a round trip longer than some 15 ms -- took two minutes, the
/// clock of a machine just started unset that long, and every calendar
/// job with it. A burst moves those requests forward in time: no request
/// more, the same samples, the same selection.
pub const BURST_INTERVAL: PollInterval = PollInterval::from_exponent(1);

/// How many of a source's first requests a burst is at most: as many as
/// its filter averages before its Kalman filter starts, so that the
/// burst ends as the filter is filled and never asks more often than for
/// that. It ends sooner at a step, at a `RATE` kiss and at an answer
/// lost.
pub const BURST_REQUESTS: usize = INITIAL_SAMPLES;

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

/// Why a server's source may not be selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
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
    /// Whether its first [`BURST_REQUESTS`] requests are a burst: as its
    /// configuration granted, until the server's `RATE` kiss ends it.
    bursting: bool,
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
                stratum: MAX_STRATUM,
                reference_id: ReferenceId::NONE,
                address,
                following: ReferenceId::of_address(local),
                looped: false,
                reach: Reach::default(),
                tries: 0,
                bursting: configuration.initial_burst,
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
    /// shorter than what the server allows. Its requests say it, and the
    /// status record, a burst's included.
    #[must_use]
    pub(crate) fn current_poll_interval(&self) -> PollInterval {
        self.controller
            .desired_poll_interval()
            .max(self.remote_min_poll_interval)
    }

    /// How long after a request the next goes: a burst's interval for the
    /// first [`BURST_REQUESTS`] requests of a source still bursting -- its
    /// filter's first samples, which it averages before its Kalman filter
    /// starts and asks for at the shortest poll interval all that time --
    /// and else its poll interval.
    #[must_use]
    pub fn request_interval(&self) -> PollInterval {
        if self.bursting && self.tries < BURST_REQUESTS {
            BURST_INTERVAL
        } else {
            self.current_poll_interval()
        }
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
        if self.bursting {
            match self.current_request {
                // A burst never cuts an answer's window short: the next
                // request waits for the last one's answer as long as an
                // answer is taken.
                Some((_, until)) if now < until => {
                    return Ok(vec![SourceAction::SetTimer(now.until(until))]);
                }
                // Its answer lost: the burst ends, and the source is asked
                // as one granted none, so that a server that does not
                // answer is given up on no sooner than before.
                Some(_) => self.bursting = false,
                None => {}
            }
        }
        if !self.reach.is_reachable() && self.tries >= STARTUP_TRIES_THRESHOLD {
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
            }),
            SourceAction::SetTimer(self.request_interval().as_system_duration().mul_f64(factor)),
        ])
    }

    /// The controller's word taken in. After a step, or one in doubt, the
    /// request out is waited for no more: its answer -- in flight, or
    /// already queued with a time read before the step -- measures the
    /// clock as it was, which the filter has moved past. And a burst ends:
    /// it is for the first step, which came -- a source over a short round
    /// trip may be selected before its filter has all its first samples.
    pub fn handle_system_update(&mut self, message: &ControllerMessage) {
        if matches!(
            message,
            ControllerMessage::Step { .. } | ControllerMessage::Restart
        ) {
            self.current_request = None;
            self.bursting = false;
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
        // A packet whose authenticator does not open is nobody's word. One
        // with none is the server's only where it is the negative
        // acknowledgement, which carries none (RFC 8915 section 5.7): read
        // unopened, it is believed only as far as such a kiss is below.
        let packet = match packet::read(bytes, &self.nts.server_to_client) {
            Ok(packet) => packet,
            Err(packet::Error::Unsealed) => match packet::read_unopened(bytes) {
                Ok(packet) if packet.is_kiss_ntsn() => packet,
                _ => return Vec::new(),
            },
            Err(_) => return Vec::new(),
        };
        let identifier = match self.current_request {
            Some((identifier, until)) if until >= now => identifier,
            _ => return Vec::new(),
        };
        if !packet.answers(&identifier) {
            // Not an answer to the request out: an old one, a replay, or
            // anybody's. Even a kiss is not taken from it.
            return Vec::new();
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
            return Vec::new();
        }
        self.negatively_acknowledged = false;
        if packet.is_kiss_rate() {
            // Asked too often: a burst ends at once, and the next request
            // waits longer than the last (RFC 5905 section 7.4) -- from
            // the kiss, its timer set anew, not after the one set before.
            self.bursting = false;
            self.remote_min_poll_interval = self
                .remote_min_poll_interval
                .doubled(self.configuration.poll_interval_limits)
                .max(self.last_poll_interval);
            vec![SourceAction::SetTimer(
                self.current_poll_interval().as_system_duration(),
            )]
        } else if packet.is_kiss_rstr() || packet.is_kiss_deny() {
            // Sealed under the session's key: the server's own word.
            vec![SourceAction::Demobilise]
        } else if packet.is_kiss()
            || packet.stratum() > MAX_STRATUM
            || packet.mode() != AssociationMode::Server
        {
            Vec::new()
        } else if packet.stratum() > 1 && packet.reference_id() == self.following {
            self.followed(&packet)
        } else {
            self.process_message(&packet, now, send, receive)
        }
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
        let message = self
            .controller
            .handle_measurement(Measurement::of(packet, send, receive, now));
        for cookie in packet.new_cookies() {
            self.nts.cookies.store(cookie.to_vec());
        }
        vec![SourceAction::UpdateSystem(SourceUpdate {
            snapshot: self.snapshot(),
            message,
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

    use atomos_cryptography::tls::Validity;

    use super::{
        Measurement, NtsSession, OneWaySourceUpdate, Reach, Source, SourceAction, Unselectable,
    };
    use crate::algorithm::kalman::{AlgorithmConfiguration, ControllerMessage};
    use crate::configuration::{Operator, SourceConfiguration, SourceId, Synchronisation};
    use crate::identifiers::ReferenceId;
    use crate::packet::Answer;
    use crate::packet::tests::{answer, answer_in, key, negative_acknowledgement, request, said};
    use crate::packet::{AssociationMode, LeapIndicator};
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
        mobilised_as(from, SourceConfiguration::default(), nts)
    }

    /// A source of operator nought in a system of its own, granted an
    /// initial burst.
    fn bursting(nts: NtsSession) -> (System, Source) {
        mobilised_as(
            local(),
            SourceConfiguration {
                initial_burst: true,
                ..SourceConfiguration::default()
            },
            nts,
        )
    }

    /// A source of operator nought in a system of its own, asked from
    /// `from` as `configuration` says.
    fn mobilised_as(
        from: IpAddr,
        configuration: SourceConfiguration,
        nts: NtsSession,
    ) -> (System, Source) {
        let mut system = System::new(
            Synchronisation::default(),
            AlgorithmConfiguration::default(),
            0.0,
        );
        let (source, actions) = system.create_ntp_source(
            SourceId(0),
            (Some(Operator(0)), Validity::Current),
            configuration,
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
        let interval = source.request_interval().as_system_duration();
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
        assert_eq!(source.handle_incoming(&again, now, send(), receive()), []);
    }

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
            assert_eq!(source.handle_incoming(&answer, now, send(), receive()), []);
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
        assert_ne!(source.handle_incoming(&answer, now, send(), receive()), []);
    }

    #[test]
    fn late_unsealed_and_foreign_answers_are_ignored() {
        let (_, mut source) = mobilised(session(8, 100));
        let now = MonotonicInstant::now();
        let bytes = polled(&mut source, now);
        let good = answered(&bytes, send(), 0.0, said());
        // After the window.
        let late = now + Duration::from_secs(6);
        assert_eq!(source.handle_incoming(&good, late, send(), receive()), []);
        // Not sealed by the session's key.
        let mut changed = good.clone();
        let last = changed.len() - 1;
        changed[last] ^= 1;
        assert_eq!(source.handle_incoming(&changed, now, send(), receive()), []);
        // An answer to another request.
        let (_, mut other) = mobilised(session(8, 100));
        let foreign = answered(&polled(&mut other, now), send(), 0.0, said());
        assert_eq!(source.handle_incoming(&foreign, now, send(), receive()), []);
        // Nothing waited for.
        let (_, mut idle) = mobilised(session(8, 100));
        assert_eq!(idle.handle_incoming(&good, now, send(), receive()), []);
    }

    /// State transitions, oracle RFC 5905 section 13's burst: a source
    /// granted a burst asks its filter's eight samples 2 s apart, then at
    /// the shortest poll interval as one granted none asks from its first
    /// request, and every request says the poll interval, never the
    /// burst's; a `RATE` kiss ends the burst at once, its timer set anew
    /// past the shortest interval; a step ends it.
    /// Verifies: M5.190
    #[test]
    fn a_burst_asks_the_filter_s_samples_two_seconds_apart_and_a_rate_kiss_ends_it() {
        let now = MonotonicInstant::now();
        let shortest = SourceConfiguration::default().poll_interval_limits.min;
        let (_, mut source) = bursting(session(8, 100));
        let (mut spacings, mut polls) = (Vec::new(), Vec::new());
        for _ in 0..super::BURST_REQUESTS + 2 {
            let bytes = polled(&mut source, now);
            spacings.push(source.request_interval());
            polls.push(request(&bytes).poll());
            let back = answered(&bytes, send(), 0.0, said());
            let _ = source.handle_incoming(&back, now, send(), receive());
        }
        let mut expected = vec![super::BURST_INTERVAL; super::BURST_REQUESTS - 1];
        expected.extend([shortest; 3]);
        assert_eq!(spacings, expected);
        assert_eq!(polls, vec![shortest; super::BURST_REQUESTS + 2]);
        // 2^1 s apart, eight of them.
        assert_eq!(super::BURST_INTERVAL, PollInterval::from_exponent(1));
        assert_eq!(super::BURST_REQUESTS, 8);
        let (_, mut plain) = mobilised(session(8, 100));
        let _ = polled(&mut plain, now);
        assert_eq!(plain.request_interval(), shortest, "none ungranted");
        let (_, mut rated) = bursting(session(8, 100));
        let bytes = polled(&mut rated, now);
        assert_eq!(rated.request_interval(), super::BURST_INTERVAL);
        let kiss = Answer {
            stratum: 0,
            reference_id: ReferenceId::KISS_RATE,
            ..said()
        };
        let back = answered(&bytes, send(), 0.0, kiss);
        let backed_off = PollInterval::from_exponent(5);
        assert_eq!(
            rated.handle_incoming(&back, now, send(), receive()),
            [SourceAction::SetTimer(backed_off.as_system_duration())]
        );
        assert_eq!(rated.request_interval(), backed_off, "the burst ended");
        let _ = polled(&mut rated, now);
        assert_eq!(rated.request_interval(), backed_off);
        let (_, mut stepped) = bursting(session(8, 100));
        let bytes = polled(&mut stepped, now);
        let back = answered(&bytes, send(), 0.0, said());
        let _ = stepped.handle_incoming(&back, now, send(), receive());
        stepped.handle_system_update(&ControllerMessage::Step { steer: 1.0 });
        assert_eq!(stepped.request_interval(), shortest, "the step ended it");
    }

    /// State transitions, oracle the window an answer is taken in: during
    /// a burst the next request waits for the last one's answer as long as
    /// it would be taken, so that no answer is cut off by the burst; an
    /// answer that comes ends the wait, the burst going on; one lost ends
    /// the burst, the source asked as one granted none.
    /// Verifies: M5.190
    #[test]
    fn a_burst_waits_for_each_answer_and_ends_at_the_first_lost() {
        let start = MonotonicInstant::now();
        let window = super::POLL_WINDOW;
        let spacing = super::BURST_INTERVAL.as_system_duration();
        let (_, mut source) = bursting(session(8, 100));
        let bytes = polled(&mut source, start);
        let early = start + spacing;
        assert_eq!(
            source.handle_timer(early).expect("an action"),
            [SourceAction::SetTimer(early.until(start + window))]
        );
        let back = answered(&bytes, send(), 0.0, said());
        let _ = source.handle_incoming(&back, early, send(), receive());
        let second = start + window;
        let _ = polled(&mut source, second);
        assert_eq!(source.request_interval(), super::BURST_INTERVAL);
        // The second answer lost.
        let waiting = second + spacing;
        assert_eq!(
            source.handle_timer(waiting).expect("an action"),
            [SourceAction::SetTimer(waiting.until(second + window))]
        );
        let _ = polled(&mut source, second + window);
        assert_eq!(
            source.request_interval(),
            SourceConfiguration::default().poll_interval_limits.min
        );
    }

    /// Error guessing, oracle the cookie count RFC 8915 section 5.7 keeps
    /// (one spent a request, those asked for back with each answer): a
    /// burst whose every second answer is lost ends with the cookies a
    /// source granted none ends the same requests with -- the burst moves
    /// the requests in time, never their count -- and no new key exchange;
    /// one whose server answers nothing starts again from the key exchange
    /// after the same three requests as before, most cookies unspent.
    /// Verifies: M5.190
    #[test]
    fn a_burst_with_lost_answers_spends_the_cookies_the_same_requests_spend() {
        let spent = |mut source: Source| {
            let mut now = MonotonicInstant::now();
            for request in 0..super::BURST_REQUESTS {
                let actions = source.handle_timer(now).expect("a request");
                assert!(
                    !actions.contains(&SourceAction::Reset),
                    "a new key exchange at request {request}"
                );
                let [SourceAction::Send(bytes), ..] = actions.as_slice() else {
                    panic!("a request: {actions:?}");
                };
                if request % 2 == 0 {
                    let back = answered(bytes, send(), 0.0, said());
                    let _ = source.handle_incoming(&back, now, send(), receive());
                }
                now = now + super::POLL_WINDOW;
            }
            (source.observe().nts_cookies, source.request_interval())
        };
        let burst = spent(bursting(session(8, 100)).1);
        assert_eq!(burst, spent(mobilised(session(8, 100)).1));
        assert_eq!(burst.0, 4);
        let (_, mut silent) = bursting(session(8, 100));
        let mut now = MonotonicInstant::now();
        for _ in 0..3 {
            let _ = polled(&mut silent, now);
            now = now + super::POLL_WINDOW;
        }
        assert_eq!(
            silent.handle_timer(now).expect("an action"),
            [SourceAction::Reset]
        );
        assert_eq!(silent.observe().nts_cookies, 5);
    }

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
        // Slowed from the kiss on, its timer set anew.
        assert_eq!(
            rated.handle_incoming(&back, now, send(), receive()),
            [SourceAction::SetTimer(
                rated.current_poll_interval().as_system_duration()
            )]
        );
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
        // An unknown kiss code, a server that keeps no time, and a mode
        // other than a server's.
        let unsynchronised = Answer {
            stratum: 17,
            ..said()
        };
        for case in 0..3 {
            let (_, mut passed) = mobilised(session(8, 100));
            let bytes = polled(&mut passed, now);
            let back = match case {
                0 => answered(&bytes, send(), 0.0, kiss(ReferenceId::from_bytes(*b"STEP"))),
                1 => answered(&bytes, send(), 0.0, unsynchronised),
                _ => answer_in(&request(&bytes), said(), AssociationMode::Broadcast),
            };
            assert_eq!(passed.handle_incoming(&back, now, send(), receive()), []);
            assert!(!passed.snapshot().reach.is_reachable());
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
        assert_eq!(source.handle_incoming(&plain, now, send(), receive()), []);
        // Nor does it end the request's wait: the sealed answer that follows
        // is taken.
        let good = answered(&bytes, send(), 0.0, said());
        assert_eq!(
            source.handle_incoming(&good, now, send(), receive()).len(),
            1
        );
    }

    #[test]
    fn two_negative_acknowledgements_in_a_row_start_a_new_key_exchange() {
        let (_, mut source) = mobilised(session(8, 100));
        let now = MonotonicInstant::now();
        let bytes = polled(&mut source, now);
        let nak = negative_acknowledgement(&request(&bytes));
        assert_eq!(source.handle_incoming(&nak, now, send(), receive()), []);
        // An answer between them clears the first.
        let good = answered(&bytes, send(), 0.0, said());
        assert_eq!(
            source.handle_incoming(&good, now, send(), receive()).len(),
            1
        );
        let bytes = polled(&mut source, now);
        let nak = negative_acknowledgement(&request(&bytes));
        assert_eq!(source.handle_incoming(&nak, now, send(), receive()), []);
        let bytes = polled(&mut source, now);
        let nak = negative_acknowledgement(&request(&bytes));
        assert_eq!(
            source.handle_incoming(&nak, now, send(), receive()),
            [SourceAction::Reset]
        );
    }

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
}
